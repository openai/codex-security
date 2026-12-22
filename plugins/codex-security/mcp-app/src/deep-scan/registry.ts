import { setTimeout as delay } from "node:timers/promises";
import { DeepScanCoordinator } from "./coordinator.js";
import type { CoordinatorOptions, ParentScanState } from "./coordinator.js";
import { isTransientPersistenceError } from "./store.js";
import type {
  CodexWorkerExecutor,
  DeepScanCoordinatorClaim,
  DeepScanRunState,
} from "./types.js";

const COORDINATOR_LEASE_MS = 30_000;
const COORDINATOR_POLL_MS = 1_000;

export {
  DeepScanCoordinator,
  DeepScanNonRetryableError,
} from "./coordinator.js";

// Construct native workers only after the claim determines which settings apply.
type RegistryOptions = Omit<CoordinatorOptions, "executor"> & {
  executor:
    | CodexWorkerExecutor
    | ((settings: CoordinatorOptions["modelSettings"]) => CodexWorkerExecutor);
};

/** Owns the live coordinators in this MCP server process. */
export class DeepScanCoordinatorRegistry {
  private readonly coordinators = new Map<string, DeepScanCoordinator>();
  private readonly observers = new Set<DeepScanCoordinator>();
  private closed = false;

  get(scan: string | DeepScanRunState): DeepScanCoordinator | undefined {
    if (typeof scan === "string") return this.coordinators.get(scan);
    const coordinator = this.coordinators.get(scan.scanId);
    return coordinator?.generation === scan.coordinatorGeneration
      ? coordinator
      : undefined;
  }

  start(
    options: RegistryOptions,
    initiatingThread?: string,
  ): DeepScanCoordinator {
    const existing = this.get(options.run);
    if (existing) return existing;
    if (this.closed) throw new Error("Deep Scan coordinator host has closed.");
    const { run } = options;
    const modelSettings =
      !initiatingThread || run.quotaResumed
        ? { model: run.model, reasoningEffort: run.reasoningEffort }
        : options.modelSettings;
    const executor =
      typeof options.executor === "function"
        ? options.executor(modelSettings)
        : options.executor;
    if (initiatingThread) executor.watchParentTurn?.(initiatingThread);
    let coordinator!: DeepScanCoordinator;
    coordinator = new DeepScanCoordinator({
      ...options,
      modelSettings,
      executor,
      observeReplacement: async (run, signal) => {
        if (this.coordinators.get(run.scanId) === coordinator) {
          this.coordinators.delete(run.scanId);
        }
        this.observers.add(coordinator);
        try {
          return await new DeepScanRemoteCoordinator({
            run,
            registry: this,
            options,
          }).wait(signal);
        } finally {
          this.observers.delete(coordinator);
        }
      },
    });
    this.coordinators.set(options.run.scanId, coordinator);
    const removeCoordinator = (): void => {
      if (this.coordinators.get(options.run.scanId) === coordinator) {
        this.coordinators.delete(options.run.scanId);
      }
    };
    void coordinator.settled().then(removeCoordinator, removeCoordinator);
    options.onStart?.(coordinator);
    coordinator.start();
    return coordinator;
  }

  async cancelAndWait(
    scanId: string,
    reason: string,
    persistCancellation: () => Promise<void>,
    readParentState: () => Promise<ParentScanState>,
  ): Promise<boolean> {
    const coordinator = this.coordinators.get(scanId);
    if (!coordinator) return false;
    await coordinator.cancelAfterPersistence(
      reason,
      persistCancellation,
      readParentState,
    );
    return true;
  }

  shutdown(reason: string): void {
    this.closed = true;
    for (const coordinator of this.coordinators.values())
      coordinator.cancel(reason);
    for (const coordinator of this.observers) coordinator.cancel(reason);
  }
}

/** Observes another MCP process without failing or duplicating its coordinator. */
export class DeepScanRemoteCoordinator {
  private nextClaimAt = Date.now() + COORDINATOR_LEASE_MS;

  constructor(
    private readonly input: {
      run: DeepScanRunState;
      registry: Pick<DeepScanCoordinatorRegistry, "get" | "start">;
      options: Omit<RegistryOptions, "run" | "observeReplacement">;
    },
  ) {}

  async wait(signal: AbortSignal | undefined): Promise<DeepScanRunState> {
    const { options, registry } = this.input;
    const threadId = options.threadId;
    if (!threadId) {
      throw new Error(
        "Observing a Deep Scan requires its owning Codex thread.",
      );
    }
    while (true) {
      if (signal?.aborted) throw remoteAbortError(signal.reason);
      let run: DeepScanRunState | undefined;
      try {
        run = await options.store.get(this.input.run.scanId, threadId);
      } catch (error) {
        if (!isTransientPersistenceError(error)) throw error;
      }
      if (run !== undefined) {
        if (run.status !== "running") return run;

        const heartbeat = run.updatedAt
          ? Date.parse(run.updatedAt)
          : Number.NaN;
        if (
          (!Number.isFinite(heartbeat) ||
            Date.now() - heartbeat >= COORDINATOR_LEASE_MS) &&
          Date.now() >= this.nextClaimAt
        ) {
          const local = registry.get(run);
          if (local) return await local.wait(signal);
          let claim: DeepScanCoordinatorClaim | undefined;
          try {
            claim = await options.store.claimCoordinator({
              scanId: run.scanId,
              threadId,
              handoffClaimToken: options.handoffClaimToken,
            });
          } catch (error) {
            if (!isTransientPersistenceError(error)) {
              try {
                const latest = await options.store.get(run.scanId, threadId);
                if (latest.status !== "running") return latest;
                throw error;
              } catch (readError) {
                if (!isTransientPersistenceError(readError)) throw readError;
              }
            }
          }
          if (claim?.acquired) {
            const coordinator = registry.start({ ...options, ...claim });
            return await coordinator.wait(signal);
          }
          if (claim) this.nextClaimAt = Date.now() + COORDINATOR_LEASE_MS;
        }
      }

      await delay(COORDINATOR_POLL_MS, undefined, { signal });
    }
  }
}

export async function startOrJoinDeepScanCoordinator(
  input: ConstructorParameters<typeof DeepScanRemoteCoordinator>[0],
): Promise<{
  coordinator: DeepScanCoordinator | DeepScanRemoteCoordinator;
  joined: boolean;
}> {
  const existing = input.registry.get(input.run);
  if (existing) return { coordinator: existing, joined: true };
  const threadId = input.options.threadId;
  if (!threadId) {
    throw new Error(
      "Starting or joining a Deep Scan requires its owning Codex thread.",
    );
  }
  const claim = await input.options.store.claimCoordinator({
    scanId: input.run.scanId,
    threadId,
    handoffClaimToken: input.options.handoffClaimToken,
  });
  if (!claim.acquired) {
    return {
      coordinator: new DeepScanRemoteCoordinator({
        run: claim.run,
        registry: input.registry,
        options: input.options,
      }),
      joined: true,
    };
  }
  // A waiter that later takes over an expired lease did not initiate the scan.
  return {
    coordinator: input.registry.start({ ...input.options, ...claim }, threadId),
    joined: false,
  };
}

function remoteAbortError(reason: unknown): Error {
  const error = new Error("Deep Scan observation was aborted.", {
    cause: reason,
  });
  error.name = "AbortError";
  return error;
}
