/// <reference lib="es2023.array" />
import { randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import { basename, dirname, join, relative, sep } from "node:path";
import {
  createWorkerUsageReceipt,
  writeWorkerUsageReceipt,
} from "./usage-receipt.js";
import { mergeBatch } from "./iteration.js";
import { setTimeout as delay } from "node:timers/promises";
import {
  createDeepScanArtifacts,
  ensureDeepScanDirectories,
  readJsonObject,
  writeJsonAtomic,
} from "./artifacts.js";
import {
  allocatePublicationIdentities,
  persistedScanUnion,
  parseScanUnion,
  addScanCoverage,
  parseStoredScanDraft,
  scanUnionToDraft,
  validateDiscoveryArtifacts,
  type ScanUnion,
} from "./artifact-validation.js";
import {
  scanDraftInputSchema,
  type DeepScanPublication,
  findingsWithinScope,
  type ScanDraftInput,
} from "../artifact-scan-draft.js";
import type { DeepScanArtifacts } from "./artifacts.js";
import { DeepScanWorkerRunner } from "./worker-runner.js";
import type { AcceptedDiscovery, DiscoveryOutcome } from "./worker-runner.js";
import {
  confirmedOwnershipChange,
  errorNameWithCode,
  abortError,
  errorMessage,
  deepScanErrorMessage,
  DeepScanNonRetryableError,
  shouldPauseForUsageLimit,
  terminalError,
  codexWorkerTurnError,
} from "./errors.js";
import type {
  CodexWorkerExecutor,
  DeepScanClock,
  DeepScanLogger,
  DeepScanReplaceableFailureKind,
  DeepScanRunState,
  DeepScanStore,
  DeepScanTerminalReason,
  PersistedDeepScanWorker,
} from "./types.js";
import { replaceableFailureKinds } from "./types.js";

const RETRY_DELAYS_MS = [60_000, 180_000, 540_000] as const;
// Native Codex user-message limit, also used in sdk/typescript/src/codex-prompt.ts.
const MAX_CODEX_INPUT_CHARACTERS = 1 << 20;
const COORDINATOR_HEARTBEAT_INTERVAL_MS = 5_000;
const DEFAULT_DISCOVERY_TIMEOUT_HOURS = 96;
const NO_REVIEW_BEFORE_DEADLINE =
  "The configured discovery time limit elapsed before any source review completed.";

interface LoopResult {
  reason: DeepScanTerminalReason;
  result?: ScanUnion;
  resultPath?: string;
}

export interface ParentScanState {
  status: string | undefined;
  failureMessage?: string;
}

export interface CoordinatorOptions {
  run: DeepScanRunState;
  workbenchDatabasePath?: string;
  store: DeepScanStore;
  executor: CodexWorkerExecutor;
  modelSettings?: Pick<DeepScanRunState, "model" | "reasoningEffort">;
  pluginRoot: string;
  clock?: DeepScanClock;
  random?: () => number;
  log?: DeepScanLogger;
  retryDelaysMs?: readonly number[];
  discoveryTimeoutMs?: number;
  handoffClaimToken?: string;
  threadId?: string;
  heartbeatIntervalMs?: number;
  observeReplacement?: (
    run: DeepScanRunState,
    signal: AbortSignal,
  ) => Promise<DeepScanRunState>;
  checkFreshTarget?: (
    run: DeepScanRunState,
    signal: AbortSignal,
    workbenchDatabasePath?: string,
  ) => Promise<void>;
  onComplete?: (
    draft: ScanDraftInput,
    signal: AbortSignal,
    publication: DeepScanPublication,
  ) => Promise<void>;
  onStopped?: (run: DeepScanRunState) => Promise<void>;
  onStart?: (coordinator: DeepScanCoordinator) => void;
}

export { DeepScanNonRetryableError } from "./errors.js";

/** Runs independent Standard scans and publishes their union. */
export class DeepScanCoordinator {
  private readonly abortController = new AbortController();
  private readonly discoveryDeadline = new AbortController();
  private readonly discoverySignal = AbortSignal.any([
    this.abortController.signal,
    this.discoveryDeadline.signal,
  ]);
  private readonly observationAbortController = new AbortController();
  private readonly clock: DeepScanClock;
  private readonly log: DeepScanLogger;
  private readonly artifacts: DeepScanArtifacts;
  private readonly discoveryWorkers: DeepScanWorkerRunner;
  private readonly terminalResult: PromiseWithResolvers<DeepScanRunState>;
  private heartbeatTimeout: ReturnType<typeof setTimeout> | undefined;
  private discoveryTimeout: ReturnType<typeof setTimeout> | undefined;
  private ownershipCheck: Promise<boolean> | undefined;
  private readonly cancellationReady = Promise.withResolvers<void>();
  private cancellationPersistence?: {
    promise: Promise<void>;
    failure?: { error: unknown };
  };
  private started = false;
  private terminal = false;
  private canceled = false;
  private externallyFailed = false;
  private failurePersisted = false;
  private setupComplete = false;
  private state: DeepScanRunState;

  constructor(private readonly options: CoordinatorOptions) {
    this.state = cloneState(options.run);
    this.clock = options.clock ?? systemClock;
    this.log = (event) => {
      try {
        void Promise.resolve(options.log?.(event)).catch(() => {});
      } catch {
        // Optional logging must not interrupt scan control flow.
      }
    };
    this.artifacts = createDeepScanArtifacts(this.state.scanDir);
    // A plugin quota pause waits for native refusal checks on failed turns.
    // Explicit cancellation and the discovery deadline still bound those checks.
    const refusalStop = new AbortController();
    this.abortController.signal.addEventListener("abort", () => {
      const { reason } = this.abortController.signal;
      if (!shouldPauseForUsageLimit(this.state, reason))
        refusalStop.abort(reason);
    });
    this.discoveryWorkers = new DeepScanWorkerRunner({
      run: this.state,
      store: options.store,
      executor: options.executor,
      artifacts: this.artifacts,
      pluginRoot: options.pluginRoot,
      clock: this.clock,
      random: options.random ?? Math.random,
      log: this.log,
      retryDelaysMs: options.retryDelaysMs ?? RETRY_DELAYS_MS,
      onNonRetryableError: (error) => this.abortController.abort(error),
      signal: this.discoverySignal,
      scanSignal: this.abortController.signal,
      refusalSignal: AbortSignal.any([
        refusalStop.signal,
        this.discoveryDeadline.signal,
        this.observationAbortController.signal,
      ]),
    });
    this.terminalResult = Promise.withResolvers<DeepScanRunState>();
  }

  start(): void {
    if (this.started) return;
    this.started = true;
    this.log({ event: "coordinator_started", scanId: this.state.scanId });
    this.scheduleDiscoveryDeadline();
    this.scheduleHeartbeat();
    void this.run().catch((error: unknown) => {
      this.logFailure("coordinator_unhandled_error", error);
      if (this.stopLocally()) this.terminalResult.reject(error);
    });
  }

  get generation(): number | undefined {
    return this.options.run.coordinatorGeneration;
  }

  settled(): Promise<DeepScanRunState> {
    return this.terminalResult.promise.then(cloneState);
  }

  async wait(signal: AbortSignal | undefined): Promise<DeepScanRunState>;
  async wait(
    signal: AbortSignal | undefined,
    timeoutMs: number,
  ): Promise<DeepScanRunState | undefined>;
  async wait(
    signal: AbortSignal | undefined,
    timeoutMs?: number,
  ): Promise<DeepScanRunState | undefined> {
    if (this.terminal) return await this.settled();
    if (signal?.aborted) throw abortError(signal.reason);
    const { promise, resolve, reject } = Promise.withResolvers<
      DeepScanRunState | undefined
    >();
    const timeout =
      timeoutMs === undefined
        ? undefined
        : setTimeout(() => resolve(undefined), timeoutMs);
    const onAbort = () => reject(abortError(signal?.reason));
    signal?.addEventListener("abort", onAbort, { once: true });
    void this.terminalResult.promise.then(resolve, reject);
    try {
      const state = await promise;
      return state && cloneState(state);
    } finally {
      clearTimeout(timeout);
      signal?.removeEventListener("abort", onAbort);
    }
  }

  private markCanceled() {
    this.state = { ...this.state, status: "canceled" };
    if (this.state.resumeAvailable) {
      delete this.state.resumeAvailable;
      delete this.state.error;
    }
  }

  cancel(reason: string): void {
    if (this.canceled || this.terminal) return;
    this.canceled = true;
    this.markCanceled();
    this.log({
      event: "coordinator_cancel_requested",
      scanId: this.state.scanId,
      reason,
    });
    this.abortController.abort(reason);
    this.observationAbortController.abort(reason);
    // The cancel operation returns promptly. Terminal waiters remain attached
    // until worker cleanup and stopped-result publication settle.
  }

  private canPersistCancellation() {
    return (
      !this.terminal &&
      !this.canceled &&
      !this.failurePersisted &&
      this.state.status !== "canceled" &&
      (this.state.status !== "interrupted" || this.state.resumeAvailable)
    );
  }

  async cancelAfterPersistence(
    reason: string,
    persistCancellation: () => Promise<void>,
    readParentState: () => Promise<ParentScanState>,
  ): Promise<DeepScanRunState> {
    const existing = this.cancellationPersistence;
    if (existing) {
      try {
        await existing.promise;
      } catch (error) {
        if (existing.failure) await this.settled();
        throw error;
      }
      return await this.settled();
    }
    if (!this.canPersistCancellation()) return await this.settled();
    const { promise, resolve, reject } = Promise.withResolvers<void>();
    // Cancellation callers share operation errors; terminal waiters inspect only
    // persistence failures below. Handle a rejection even with no joined caller.
    void promise.catch(() => {});
    const persistence: NonNullable<typeof this.cancellationPersistence> = {
      promise,
    };
    this.cancellationPersistence = persistence;
    try {
      const parent = await readParentState();
      const parentStatus = parent.status;
      if (parentStatus === "failed")
        this.failExternallyPersisted(parent.failureMessage);
      if (parentStatus === "canceled") this.cancel(reason);
      if (parentStatus === "running" && this.canPersistCancellation()) {
        // A quota pause can have a live successor. Abort observation before
        // waiting for cleanup, which may be waiting for that successor.
        if (this.state.status === "running" || this.state.resumeAvailable)
          this.cancel(reason);
        await this.cancellationReady.promise;
        if (!this.failurePersisted) {
          try {
            await persistCancellation();
            this.cancel(reason);
          } catch (error) {
            let parentStopped = false;
            const { threadId, store } = this.options;
            if (
              this.state.status === "succeeded" ||
              (this.canceled && threadId)
            ) {
              try {
                const { status } = await readParentState();
                // Another process can seal the parent before our finish
                // response arrives, even if that response is lost.
                if (status === "complete" && this.canceled && threadId) {
                  const saved = await store.get(this.state.scanId, threadId);
                  if (
                    saved.status === "succeeded" &&
                    saved.coordinatorGeneration ===
                      this.state.coordinatorGeneration
                  ) {
                    this.state = saved;
                    this.canceled = false;
                  }
                }
                parentStopped =
                  this.state.status === "succeeded" &&
                  (status === "complete" || status === "failed");
              } catch {
                // Preserve the cancellation diagnostic if reconciliation fails.
              }
            }
            if (!parentStopped) persistence.failure = { error };
            throw error;
          }
        }
      }
    } catch (error) {
      reject(error);
      if (!persistence.failure) {
        this.cancellationPersistence = undefined;
        throw error;
      }
    } finally {
      // Cleanup still inspects durable state and preserves results when the
      // process lost a committed response, then reports the persistence failure.
      resolve();
    }
    const settled = await this.settled();
    if (persistence.failure) throw persistence.failure.error;
    return settled;
  }

  failExternallyPersisted(reason: string | undefined): void {
    if (this.terminal || (this.externallyFailed && !this.state.resumeAvailable))
      return;
    this.externallyFailed = true;
    this.failurePersisted = true;
    this.state = { ...this.state, status: "failed", error: reason };
    delete this.state.resumeAvailable;
    this.log({
      event: "coordinator_external_failure",
      scanId: this.state.scanId,
      reason,
    });
    this.abortController.abort(reason);
    // The caller already persisted this failure. Keep that stable state while
    // run() waits for workers instead of rewriting it as cancellation.
  }

  private async run(): Promise<void> {
    let unconfirmedPause: Error | undefined;
    try {
      // A replacement coordinator must honor a worker failure committed before handoff.
      if (this.state.error) throw codexWorkerTurnError(this.state.error);
      await ensureDeepScanDirectories(this.artifacts);
      if (this.canceled || this.externallyFailed) return;

      if (this.options.checkFreshTarget && isFreshRun(this.state)) {
        await this.options.checkFreshTarget(
          this.state,
          this.discoverySignal,
          this.options.workbenchDatabasePath,
        );
      }
      if (this.canceled || this.externallyFailed) return;

      this.setupComplete = true;
      const loopResult = await this.runIterations();
      // Recovery can reach publication without dispatching a worker.
      await this.options.executor.prepareParentTurn?.(
        this.state.scanDir,
        this.abortController.signal,
      );
      await this.checkParentRefusal();
      if (this.canceled || this.externallyFailed) return;
      this.abortController.signal.throwIfAborted();
      const draft = loopResult.result
        ? scanUnionToDraft({
            ...loopResult.result,
            findings: this.scopedFindings(loopResult.result),
          })
        : scanDraftInputSchema.parse({
            scanId: this.state.scanId,
            findings: [],
            scope: { limitations: [NO_REVIEW_BEFORE_DEADLINE] },
            reviewState: {
              surfaces: [],
              explicitExclusions: [],
              deferred: [{ reason: NO_REVIEW_BEFORE_DEADLINE }],
            },
          });
      if (draft.scanId !== this.state.scanId) {
        throw new Error(
          "Deep Scan aggregate does not match its authoritative scan identity.",
        );
      }
      await this.options.onComplete?.(draft, this.abortController.signal, {
        coordinatorGeneration: this.state.coordinatorGeneration,
        resultPath: loopResult.resultPath ?? null,
      });
      if (this.canceled || this.externallyFailed) return;
      await this.checkParentRefusal();
      this.abortController.signal.throwIfAborted();
      const completed = await this.options.store.finish({
        scanId: this.state.scanId,
        reason: loopResult.reason,
        manifestPath: join(this.state.scanDir, "scan-manifest.json"),
        omittedWorkerIds: [],
      });
      if (this.canceled || this.externallyFailed) return;
      this.state = completed;
      this.log({
        event: "coordinator_terminal",
        scanId: this.state.scanId,
        reason: loopResult.reason,
      });
    } catch (error) {
      if (this.canceled) return;
      const change = confirmedOwnershipChange(error, this.state.scanId);
      if (await this.lostOwnership(change?.run)) return;
      const stop = this.abortController.signal.reason;
      error = terminalError(this.state, stop, error) ?? error;
      // The native parent may have refused while quota stopped discovery.
      if (shouldPauseForUsageLimit(this.state, error)) {
        const refusal = await this.options.executor.readParentRefusal?.();
        if (refusal) error = new DeepScanNonRetryableError(refusal);
      }
      if (!this.setupComplete && !this.state.error) {
        this.logFailure("setup_failed", error);
      }
      this.abortController.abort(errorMessage(error));
      if (this.canceled || this.externallyFailed) return;
      unconfirmedPause = await this.persistFailure(error);
      if (this.canceled || this.externallyFailed) return;
      this.logFailure("coordinator_failed", error);
    } finally {
      // A worker can finish an atomic draft write while cancellation is being
      // persisted. Publish saved output only after every local writer settles.
      await this.ownershipCheck;
      this.cancellationReady.resolve();
      if (this.options.onStopped && this.options.threadId) {
        let current: DeepScanRunState | undefined;
        let persistence: Promise<void> | undefined;
        do {
          persistence = this.cancellationPersistence?.promise;
          await persistence?.catch(() => {});
          current = undefined;
          try {
            current = await this.options.store.get(
              this.state.scanId,
              this.options.threadId,
            );
          } catch (error) {
            this.logFailure("coordinator_terminal_state_read_failed", error);
          }
          // A heartbeat may have begun observing a successor during get().
          await this.ownershipCheck;
        } while (persistence !== this.cancellationPersistence?.promise);
        // The owner can resume from progress before the pause reply arrives.
        if (
          current &&
          !this.canceled &&
          ((unconfirmedPause && this.state.status === "running") ||
            this.state.resumeAvailable)
        )
          await this.followOwner(current);
        const stopped =
          current?.status === "failed" || current?.status === "canceled";
        if (current && stopped) {
          this.state = current;
          this.failurePersisted = current.status === "failed";
        }
        if (
          current &&
          stopped &&
          current.coordinatorGeneration === this.generation
        ) {
          try {
            await this.options.onStopped(current);
          } catch (error) {
            const publicationFailure = `Saved result publication failed: ${deepScanErrorMessage(error)}`;
            const originalFailure = current.error?.trim();
            const diagnostic = originalFailure
              ? `${publicationFailure}\nOriginal Deep Scan failure:\n${originalFailure}`
              : publicationFailure;
            const localState = {
              ...this.state,
              error: diagnostic,
            };
            try {
              this.state =
                await this.options.store.recordStoppedPublicationFailure(
                  this.state.scanId,
                  publicationFailure,
                  current.coordinatorGeneration,
                );
            } catch (persistError) {
              this.state = localState;
              this.logFailure(
                "coordinator_result_preservation_failure_persistence_error",
                persistError,
              );
            }
            this.logFailure("coordinator_result_preservation_failed", error);
          }
        }
      }
      if (this.canceled || this.externallyFailed) {
        this.log({
          event: "coordinator_cleanup_settled",
          scanId: this.state.scanId,
        });
      }
      if (this.cancellationPersistence)
        await this.cancellationPersistence.promise.catch(() => {});
      if (this.cancellationPersistence?.failure && !this.failurePersisted) {
        throw this.cancellationPersistence.failure.error;
      }
      if (this.canceled && !this.failurePersisted) this.markCanceled();
      if (unconfirmedPause && this.state.status === "running")
        throw unconfirmedPause;
      if (this.stopLocally())
        this.terminalResult.resolve(cloneState(this.state));
    }
  }

  private async persistFailure(failure: unknown) {
    const message = deepScanErrorMessage(failure);
    const pause = shouldPauseForUsageLimit(this.state, failure);
    const reason = pause ? "usage_limit" : "failed";
    const { scanId } = this.state;
    for (let attempt = 1; ; attempt++) {
      try {
        const state = await this.options.store.fail(scanId, message, reason);
        if (this.canceled || this.externallyFailed) return;
        this.state = state;
        this.failurePersisted ||= state.status === "failed";
        return;
      } catch (error) {
        if (this.canceled || this.externallyFailed) return;
        const change = confirmedOwnershipChange(error, scanId);
        if ((pause || change) && (await this.lostOwnership(change?.run)))
          return;
        if (this.canceled) return;
        // A pause may have succeeded even if its reply was lost. Retry once
        // only after checking for a saved pause or coordinator takeover.
        if (pause && attempt === 1) continue;
        this.logFailure("coordinator_failure_persistence_error", error);
        if (pause)
          return new Error(
            `Could not confirm a usage limit pause for Deep Scan ${scanId}: ${deepScanErrorMessage(error)}\n${message}`,
            { cause: error },
          );
        this.state = { ...this.state, status: "failed", error: message };
        return;
      }
    }
  }

  private stopLocally(): boolean {
    if (this.terminal) return false;
    this.terminal = true;
    clearTimeout(this.heartbeatTimeout);
    this.heartbeatTimeout = undefined;
    clearTimeout(this.discoveryTimeout);
    this.discoveryTimeout = undefined;
    return true;
  }

  private scheduleDiscoveryDeadline(): void {
    const now = this.clock.now();
    const createdAt =
      this.state.createdAt === undefined
        ? now
        : Date.parse(this.state.createdAt);
    const startedAt = Number.isFinite(createdAt) ? createdAt : now;
    const discoveryTimeoutMs =
      this.options.discoveryTimeoutMs ??
      (this.state.config.maxTimeHours ?? DEFAULT_DISCOVERY_TIMEOUT_HOURS) *
        60 *
        60 *
        1_000;
    const remainingMs = startedAt + discoveryTimeoutMs - now;
    if (remainingMs <= 0) {
      this.stopDiscoveryAtDeadline();
      return;
    }
    this.discoveryTimeout = setTimeout(() => {
      this.discoveryTimeout = undefined;
      this.stopDiscoveryAtDeadline();
    }, remainingMs);
    this.discoveryTimeout.unref?.();
  }

  private stopDiscoveryAtDeadline(): void {
    if (this.terminal || this.discoveryDeadline.signal.aborted) return;
    this.log({
      event: "discovery_deadline_reached",
      scanId: this.state.scanId,
    });
    this.discoveryDeadline.abort("deep_scan_discovery_deadline_reached");
  }

  private scheduleHeartbeat(): void {
    if (
      this.terminal ||
      this.externallyFailed ||
      !this.options.threadId ||
      !this.state.coordinatorGeneration
    ) {
      return;
    }
    this.heartbeatTimeout = setTimeout(() => {
      void this.renewHeartbeat();
    }, this.options.heartbeatIntervalMs ?? COORDINATOR_HEARTBEAT_INTERVAL_MS);
    this.heartbeatTimeout.unref?.();
  }

  private async checkParentRefusal(): Promise<void> {
    if (this.abortController.signal.aborted || this.terminal) return;
    const refusal = await this.options.executor.readParentRefusal?.();
    if (!refusal || this.terminal || this.abortController.signal.aborted)
      return;
    this.abortController.abort(new DeepScanNonRetryableError(refusal));
  }

  private async renewHeartbeat(): Promise<void> {
    const threadId = this.options.threadId;
    if (this.terminal || !threadId) return;
    try {
      await this.options.store.heartbeatCoordinator({
        scanId: this.state.scanId,
        threadId,
        handoffClaimToken: this.options.handoffClaimToken,
      });
    } catch (error) {
      this.logFailure("coordinator_heartbeat_failed", error);
    }
    this.scheduleHeartbeat();
    if (this.terminal || this.ownershipCheck) return;
    const ownershipCheck = this.lostOwnership();
    this.ownershipCheck = ownershipCheck;
    try {
      if (!(await ownershipCheck)) await this.checkParentRefusal();
    } finally {
      if (this.ownershipCheck === ownershipCheck)
        this.ownershipCheck = undefined;
    }
  }

  private async lostOwnership(current?: DeepScanRunState): Promise<boolean> {
    const { threadId } = this.options;
    if (this.externallyFailed || this.terminal || !threadId)
      return this.externallyFailed;
    try {
      current ??= await this.options.store.get(this.state.scanId, threadId);
      this.failurePersisted ||= current.status === "failed";
    } catch (readError) {
      this.logFailure("coordinator_ownership_read_failed", readError);
      return this.externallyFailed;
    }
    if (this.externallyFailed || this.terminal) return this.externallyFailed;
    return this.followOwner(current);
  }

  private async followOwner(current: DeepScanRunState) {
    const newer =
      current.coordinatorGeneration !== undefined &&
      this.state.coordinatorGeneration !== undefined &&
      current.coordinatorGeneration > this.state.coordinatorGeneration;
    if (!newer && current.status === "running") return false;
    if (!newer && this.state.resumeAvailable && current.resumeAvailable)
      return true;

    this.externallyFailed = true;
    this.state = current;
    clearTimeout(this.heartbeatTimeout);
    this.heartbeatTimeout = undefined;
    this.abortController.abort("deep_scan_coordinator_lease_lost");
    if (
      !this.canceled &&
      current.status === "running" &&
      this.options.observeReplacement
    ) {
      try {
        this.state = await this.options.observeReplacement(
          current,
          this.observationAbortController.signal,
        );
        this.failurePersisted ||= this.state.status === "failed";
      } catch (observeError) {
        if (this.observationAbortController.signal.aborted) return true;
        this.logFailure(
          "coordinator_replacement_observation_failed",
          observeError,
        );
        this.state = {
          ...current,
          status: "failed",
          error: `Deep Scan replacement observation failed: ${errorMessage(observeError)}`,
        };
      }
    }
    return true;
  }

  private scopedFindings(result: ScanUnion) {
    return findingsWithinScope(result.findings, {
      includePaths: this.state.includePaths ?? [this.state.scope],
      filePaths: this.state.filePaths,
      excludePaths: this.state.excludePaths,
    });
  }

  private async runIterations(): Promise<LoopResult> {
    const { scanId, config } = this.state;
    const signal = this.abortController.signal;
    const deadline = this.discoveryDeadline.signal;
    const accepted = await this.recoverAcceptedDiscoveries();
    let acceptedCount = accepted.length;
    const persisted = this.state.workers;
    const merged = new Set(
      persisted.filter((w) => w.mergeState === "merged").map((w) => w.id),
    );
    let batch = accepted.filter((w) => !merged.has(w.id));
    const checkpointNumber = (resultPath: string) =>
      workerLabelSequence(
        relative(this.artifacts.dedupRoot, resultPath).split(sep)[0]!,
        "dedup",
      );
    let resultPath = persisted
      .flatMap((worker) =>
        worker.kind === "dedup" &&
        worker.status === "succeeded" &&
        worker.resultManifestPath
          ? [worker.resultManifestPath]
          : [],
      )
      .sort((a, b) => Number(checkpointNumber(b) - checkpointNumber(a)))[0];
    const result = await this.restoreUnion(
      resultPath,
      accepted.filter((w) => merged.has(w.id)),
    );
    allocatePublicationIdentities(this.scopedFindings(result));
    const scanLabel = await nextWorkerLabel(
      this.artifacts.workersRoot,
      "discovery",
      persisted,
      this.state.dispatchedCount,
    );
    const checkpointLabel = await nextWorkerLabel(
      this.artifacts.dedupRoot,
      "dedup",
      persisted,
    );
    let pass = persisted.filter(
      (w) => w.kind === "dedup" && w.status === "succeeded",
    ).length;
    let dispatched = this.state.dispatchedCount;
    let streak = this.state.noNewStreak;
    let errors = this.state.consecutiveErrors;
    let failure = latestPersistedReplaceableFailure(persisted);
    const recordOutcome = (error?: typeof failure) => {
      if (errors >= config.stopAfterConsecutiveErrors) return;
      errors = error ? errors + 1 : 0;
      if (error) failure = error;
    };
    if (batch.length) {
      // SQLite observed completion order. Replay the uncheckpointed outcomes
      // in dispatch order, including failures before a later accepted worker.
      const lastMerged = accepted.findLast((worker) => merged.has(worker.id));
      const boundary = lastMerged
        ? discoverySequence(dirname(lastMerged.resultPath))
        : -1n;
      const pending = persisted
        .filter(
          (w) =>
            w.kind === "discovery" &&
            discoverySequence(w.artifactDir) > boundary,
        )
        .sort((a, b) =>
          Number(
            discoverySequence(a.artifactDir) - discoverySequence(b.artifactDir),
          ),
        );
      errors = 0;
      for (const worker of pending) {
        const error = persistedReplaceableFailure(worker);
        if (error || worker.status === "succeeded") recordOutcome(error);
      }
    }
    await this.options.store.startDiscovery(
      scanId,
      this.options.handoffClaimToken,
      this.options.modelSettings,
    );

    this.logProgress(acceptedCount);

    for (;;) {
      signal.throwIfAborted();
      if (batch.length) {
        // Newly dispatched scans arrive in launch order. Recovery uses the same labels.
        const { counts: newCounts, stop } = await this.mergeAcceptedBatch(
          result,
          batch,
        );
        for (const count of newCounts) {
          streak = count ? 0 : streak + 1;
        }
        resultPath = join(
          await reserveWorkerDirectory(
            this.artifacts.dedupRoot,
            checkpointLabel,
          ),
          "output",
          "result.json",
        );
        allocatePublicationIdentities(this.scopedFindings(result));
        await writeJsonAtomic(resultPath, persistedScanUnion(result));
        const iterationId = randomUUID();
        const saved = await this.options.store.recordIteration({
          id: iterationId,
          scanId,
          workerIds: batch.map((w) => w.id),
          resultPath,
          noNewStreak: streak,
          consecutiveErrors: errors,
        });
        signal.throwIfAborted();
        this.state = saved;
        this.log({
          event: "dedup_committed",
          scanId,
          workerId: iterationId,
          pass: ++pass,
          count: batch.length,
          newFindings: newCounts.reduce((sum, count) => sum + count, 0),
          retainedFindings: result.findings.length,
        });
        this.logProgress(acceptedCount);
        if (stop) throw stop;
      }
      if (errors >= config.stopAfterConsecutiveErrors && failure) {
        throw new Error(
          `Deep Scan stopped after ${errors} consecutive unsuccessful discovery workers ` +
            `(limit: ${config.stopAfterConsecutiveErrors}); last failure (${failure.kind}): ${failure.message}`,
        );
      }
      if (
        deadline.aborted ||
        streak >= config.stopAfterNoNew ||
        dispatched >= config.maxDiscoveryRuns
      ) {
        if (!resultPath && !deadline.aborted) {
          throw new Error(
            "Deep Scan reached its configured discovery limit without accepting a complete discovery" +
              (failure
                ? `; last failure (${failure.kind}): ${failure.message}`
                : "."),
          );
        }
        const reason =
          !deadline.aborted && streak >= config.stopAfterNoNew
            ? "saturated"
            : "capped";
        return { reason, result: resultPath ? result : undefined, resultPath };
      }

      const count = Math.min(
        config.workers,
        config.maxDiscoveryRuns - dispatched,
      );
      dispatched += count;
      const previousFindings = result.findings.map(({ title, locations }) => {
        const site =
          locations.find(({ role }) => role === "root_control") ?? locations[0];
        return `${site.path}:${site.startLine} ${title}`;
      });
      const outcomes = await this.scanBatch(count, scanLabel, previousFindings);
      signal.throwIfAborted();
      batch = [];
      for (const outcome of outcomes) {
        if (outcome.status === "succeeded") {
          recordOutcome();
          batch.push(outcome.worker);
          acceptedCount++;
        } else if (outcome.status === "failed") {
          recordOutcome({ kind: outcome.kind, message: outcome.error.message });
          this.log({
            event: "discovery_worker_replaced",
            scanId,
            workerId: outcome.workerId,
            reason: outcome.kind,
          });
        } else if (!deadline.aborted) {
          throw new Error(
            `Discovery worker ${outcome.workerId} was canceled unexpectedly.`,
          );
        }
      }
    }
  }

  private async mergeAcceptedBatch(
    result: ScanUnion,
    batch: AcceptedDiscovery[],
  ) {
    let stop: DeepScanNonRetryableError | undefined;
    const counts = await mergeBatch(
      result,
      batch,
      this.artifacts.scanDir,
      async (prompt, schema, read) => {
        if (stop) throw stop;
        try {
          return await this.compareReports(prompt, schema, read);
        } catch (error) {
          stop = terminalError(this.state, stop, error);
          throw error;
        }
      },
      (error) => {
        this.abortController.signal.throwIfAborted();
        this.log({
          event: "finding_comparison_failed",
          scanId: this.state.scanId,
          reason: errorMessage(error),
        });
      },
    );
    // Wait for all comparisons before pausing. At the deadline publish the
    // separate reports with the comparison limitation recorded by mergeBatch.
    if (shouldPauseForUsageLimit(this.state, stop)) {
      if (!this.discoveryDeadline.signal.aborted) throw stop;
      stop = undefined;
    }
    return { counts, stop };
  }

  private async compareReports<T>(
    prompt: string,
    schema: Record<string, unknown>,
    read: (response: string) => T,
  ): Promise<T> {
    const { executor } = this.options;
    if (!executor.compareFindings)
      throw new Error("No Deep Scan finding comparison executor");
    // Split oversized comparisons before recording an attempt. Codex rejects
    // these locally before a model turn can produce a usage receipt.
    if (prompt.length > MAX_CODEX_INPUT_CHARACTERS) {
      const characters = prompt[Symbol.iterator]().reduce(
        (count) => count + 1,
        0,
      );
      if (characters > MAX_CODEX_INPUT_CHARACTERS)
        throw new Error(
          `Input exceeds the maximum length of ${MAX_CODEX_INPUT_CHARACTERS} characters (actual ${characters})`,
        );
    }
    const { scanId, workerUsageDirectory } = this.state;
    const signal = this.abortController.signal;
    const startedAt = new Date(this.clock.now()).toISOString();
    const attemptId = randomUUID();
    const receipt = createWorkerUsageReceipt(
      { scanId, workerId: attemptId, kind: "compare", attemptId, attempt: 1 },
      startedAt,
    );
    const persist = async () => {
      if (!workerUsageDirectory) return;
      receipt.observedAt = new Date(this.clock.now()).toISOString();
      try {
        await writeWorkerUsageReceipt(workerUsageDirectory, receipt);
      } catch (error) {
        this.log({
          event: "worker_usage_unavailable",
          scanId,
          attemptId,
          reason: errorMessage(error),
        });
      }
    };
    await persist();
    try {
      const report = await executor.compareFindings(
        prompt,
        this.artifacts.deepRoot,
        signal,
        schema,
        {
          attemptId,
          workerUsageDirectory,
          onThreadStarted: async (id) => {
            receipt.threadId = id;
            await persist();
          },
          onUsage: async (usage, turnId) => {
            receipt.usage = usage;
            receipt.turnId = turnId;
            await persist();
          },
        },
      );
      const result = read(report);
      receipt.outcome = "succeeded";
      return result;
    } catch (error) {
      receipt.outcome = signal.aborted ? "canceled" : "failed";
      throw error;
    } finally {
      await persist();
    }
  }

  private async restoreUnion(
    resultPath: string | undefined,
    merged: AcceptedDiscovery[],
  ): Promise<ScanUnion> {
    if (!resultPath) {
      if (merged.length)
        throw new Error("Deep Scan is missing its saved iteration result.");
      return { scanId: this.state.scanId, findings: [] };
    }
    const result = parseStoredScanDraft(
      await readJsonObject(resultPath, this.artifacts.dedupRoot),
      "Saved Deep Scan iteration",
      this.state.scanId,
      parseScanUnion,
    );
    for (const worker of merged)
      addScanCoverage(result, worker, this.artifacts.scanDir);
    return result;
  }

  private async scanBatch(
    count: number,
    nextLabel: () => string,
    previousFindings: string[],
  ): Promise<DiscoveryOutcome[]> {
    // Reserve in dispatch order. Another coordinator may create one of these
    // labels after our directory listing but before we write its prompt.
    const labels: string[] = [];
    for (let i = 0; i < count; i++) {
      labels.push(
        basename(
          await reserveWorkerDirectory(this.artifacts.workersRoot, nextLabel),
        ),
      );
    }
    const scans = labels.map(async (label) => {
      try {
        return await this.discoveryWorkers.runDiscoveryWorker(
          randomUUID(),
          label,
          previousFindings,
        );
      } catch (error) {
        this.abortController.abort(error);
        throw error;
      }
    });
    // Wait for sibling cleanup before publishing a failure or starting another batch.
    const settled = await Promise.allSettled(scans);
    const { signal } = this.abortController;
    let stop: unknown = signal.reason;
    const outcomes: DiscoveryOutcome[] = [];
    for (const scan of settled) {
      if (scan.status === "fulfilled") outcomes.push(scan.value);
      else if (confirmedOwnershipChange(scan.reason, this.state.scanId))
        throw scan.reason;
      else if (shouldPauseForUsageLimit(this.state, stop))
        stop = terminalError(this.state, stop, scan.reason);
    }
    // Every rejected worker aborts the batch. A later quota error cannot
    // replace the persistence or execution error that actually stopped it.
    if (signal.aborted) throw stop;
    return outcomes;
  }

  private async recoverAcceptedDiscoveries(): Promise<AcceptedDiscovery[]> {
    const recovered: AcceptedDiscovery[] = [];
    for (const worker of this.state.workers) {
      if (worker.kind !== "discovery" || worker.status !== "succeeded")
        continue;
      if (!worker.resultManifestPath || !worker.completionSequence) {
        throw new Error(
          `Accepted discovery ${worker.id} has incomplete persisted evidence.`,
        );
      }
      const result = await validateDiscoveryArtifacts(
        this.artifacts,
        worker.resultManifestPath,
        this.state.scanId,
        this.state,
        "previously-accepted",
      );
      recovered.push({
        id: worker.id,
        resultPath: worker.resultManifestPath,
        result,
        attempt: worker.attempt,
      });
    }
    return recovered.sort((a, b) =>
      Number(
        discoverySequence(dirname(a.resultPath)) -
          discoverySequence(dirname(b.resultPath)),
      ),
    );
  }

  private logFailure(event: string, error: unknown): void {
    this.log({
      event,
      scanId: this.state.scanId,
      reason: error instanceof Error ? errorNameWithCode(error) : typeof error,
    });
  }

  private logProgress(count: number): void {
    this.log({
      event: "progress_updated",
      scanId: this.state.scanId,
      count,
      completed: count,
    });
  }
}

const systemClock: DeepScanClock = {
  now: () => Date.now(),
  sleep: async (delayMs, signal) => {
    await delay(delayMs, undefined, { signal });
  },
};

async function reserveWorkerDirectory(
  root: string,
  nextLabel: () => string,
): Promise<string> {
  for (;;) {
    const directory = join(root, nextLabel());
    try {
      // A coordinator being replaced can still be reserving its last directory.
      await fs.mkdir(directory);
      return directory;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    }
  }
}

async function nextWorkerLabel(
  root: string,
  kind: "dedup" | "discovery",
  persisted: PersistedDeepScanWorker[],
  minimum = 0,
): Promise<() => string> {
  const labels = [
    ...(await fs.readdir(root)),
    ...persisted
      .filter((worker) => worker.kind === kind)
      .map((worker) => basename(dirname(worker.artifactDir))),
  ];
  let last = labels.reduce((n, name) => {
    const sequence = workerLabelSequence(name, kind);
    return sequence > n ? sequence : n;
  }, BigInt(minimum));
  return () => `${kind}-${String(++last).padStart(4, "0")}`;
}

function workerLabelSequence(
  label: string,
  kind: "discovery" | "dedup",
): bigint {
  const match = label.match(new RegExp(`^${kind}-(\\d+)$`));
  return match ? BigInt(match[1]!) : 0n;
}

function cloneState(state: DeepScanRunState): DeepScanRunState {
  return { ...state, config: { ...state.config } };
}

function isFreshRun(state: DeepScanRunState): boolean {
  // A coordinator can persist the discovery phase before dispatching its first worker.
  return (
    state.dispatchedCount === 0 &&
    !state.workers.some((worker) => worker.kind !== "setup") &&
    state.dedupInputs.length === 0
  );
}

function discoverySequence(artifactDir: string): bigint {
  return workerLabelSequence(basename(dirname(artifactDir)), "discovery");
}

function latestPersistedReplaceableFailure(
  workers: PersistedDeepScanWorker[],
): { kind: DeepScanReplaceableFailureKind; message: string } | undefined {
  for (const worker of [...workers].reverse()) {
    const failure = persistedReplaceableFailure(worker);
    if (failure) return failure;
  }
  return undefined;
}

function persistedReplaceableFailure(
  worker: PersistedDeepScanWorker,
): { kind: DeepScanReplaceableFailureKind; message: string } | undefined {
  if (
    worker.kind !== "discovery" ||
    worker.status !== "canceled" ||
    !worker.error
  )
    return undefined;
  for (const kind of replaceableFailureKinds) {
    const prefix = `${kind}:`;
    if (worker.error.startsWith(prefix)) {
      return { kind, message: worker.error.slice(prefix.length).trim() };
    }
  }
  return undefined;
}
