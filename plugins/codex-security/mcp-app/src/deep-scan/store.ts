import type { DeepScanCommand } from "../workbench/deep-state.js";
import type { savedScanCommand } from "../workbench-client.js";
import { workbenchArgs, type WorkbenchFields } from "../workbench-arguments.js";
import { readDeepScanProjectConfig } from "./project-config.js";
import { bindValidationProviderConfiguration } from "../validation-provider.js";
import {
  validationProviderFromConfiguration,
  type ValidationProviderConfiguration,
} from "#validation-runtime";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { writeJsonAtomic } from "./artifacts.js";
import { parseDeepScan, parseWorker } from "./response.js";

export { parseDeepScan };

export class ConcurrentDeepScanConfirmation extends Error {
  constructor(readonly activeScans: unknown[]) {
    super("Confirm before starting another Deep Scan.");
  }
}
import {
  deepScanErrorMessage,
  DeepScanNonRetryableError,
  DeepScanOwnershipChangedError,
  isStaleCoordinatorGenerationError,
} from "./errors.js";
import type {
  DeepScanCoordinatorClaim,
  DeepScanCoordinatorLeaseInput,
  DeepScanRunState,
  DeepScanTerminalReason,
  DeepScanWorkerMutation,
  PersistedDeepScanWorker,
} from "./types.js";

type JsonObject = Record<string, unknown>;
export type WorkbenchRunner = (
  args: string[],
  input?: string,
) => Promise<JsonObject>;

const WORKFLOW_VERSION = "deep-scan-mcp/v1";
const MAX_IDEMPOTENT_PERSISTENCE_ATTEMPTS = 3;
const PERSISTENCE_RETRY_BASE_DELAY_MS = 100;

type MutationIds = { scanId?: string; workerId?: string };
type Mutation = MutationIds & { operation: string };

class DeepScanPersistenceError extends Error {
  name = "DeepScanPersistenceError";
}

function persistenceFailure(
  request: Mutation,
  error: unknown,
  attempts: number,
  elapsedMs: number,
) {
  const { operation, scanId, workerId } = request;
  const diagnostic = deepScanErrorMessage(error);
  const records = persistenceErrorRecords(error);
  function firstNumber(field: string, fallback: string) {
    for (const record of records) {
      if (typeof record[field] === "number") return record[field];
      if (typeof record[fallback] === "number") return record[fallback];
    }
  }
  const details = {
    ...request,
    attempts,
    elapsedMs,
    code: records.find(
      (r) => typeof r.code === "string" || typeof r.code === "number",
    )?.code,
    exitCode: firstNumber("exitCode", "code"),
    signal: records.find((r) => typeof r.signal === "string")?.signal,
    killed: records.find((r) => typeof r.killed === "boolean")?.killed,
    timeoutMs: firstNumber("timeoutMs", "timeout"),
  };
  const failure = new DeepScanPersistenceError(
    `Deep Scan persistence operation ${operation} failed after ${attempts} attempts` +
      `${scanId ? ` for scan ${scanId}` : ""}` +
      `${workerId ? ` and worker ${workerId}` : ""}: ${diagnostic}`,
    { cause: error },
  );
  console.error(
    JSON.stringify({
      component: "codex_security_deep_scan",
      event: "persistence_retry_exhausted",
      ...details,
      error: diagnostic,
    }),
  );
  return Object.assign(failure, details);
}

const RETRYABLE_PERSISTENCE_COMMANDS = new Set([
  "upsert-deep-scan-worker",
  "record-deep-scan-iteration",
  "finish-deep-scan",
  "record-deep-scan-publication-failure",
]);

type Lease = DeepScanCoordinatorLeaseInput & {
  scanDir: string;
  generation: number;
};

function leaseLost(run: DeepScanRunState, lease: Lease) {
  return (
    run.status !== "running" ||
    (run.coordinatorGeneration !== undefined &&
      run.coordinatorGeneration > lease.generation)
  );
}

export class WorkbenchDeepScanStore {
  private writeTail: Promise<void> = Promise.resolve();
  private readonly coordinatorLeases = new Map<string, Lease>();

  constructor(
    private readonly runWorkbench: WorkbenchRunner,
    private readonly savedCommand?: typeof savedScanCommand,
  ) {}

  private saved(
    command: DeepScanCommand | "update-progress" | "preserve-scan-results",
    fields: WorkbenchFields & MutationIds,
    stdin?: string,
  ) {
    const { scanId, workerId } = fields;
    const fallback = () => {
      const { message, ...other } = fields;
      const args = workbenchArgs(command, other);
      if (message !== undefined) args.push(`--message=${message}`);
      return this.runWorkbench(args, stdin);
    };
    const run = () =>
      this.savedCommand &&
      !(command === "fail-deep-scan" && fields.manifestPath) &&
      !fields.stagedManifestPath
        ? this.savedCommand(
            command,
            command === "update-progress"
              ? { ...fields, ackOnly: true }
              : structuredClone(fields),
            fallback,
            stdin,
          )
        : fallback();
    return command === "get-deep-scan"
      ? run()
      : this.enqueueWrite({ operation: command, scanId, workerId }, run);
  }

  preserveResults(fields: WorkbenchFields) {
    return this.saved("preserve-scan-results", structuredClone(fields));
  }

  async begin(input: {
    scanId?: string;
    targetPath?: string;
    scope?: string;
    confirmedConcurrentScanIds?: string[];
    userContext?: string;
    projectConfigPath?: string;
    handoffClaimToken?: string;
    model?: string;
    reasoningEffort?: string;
    serviceTier?: string;
    threadId: string;
    modelThreadId?: string;
    scanRoot: string;
  }): Promise<DeepScanRunState & { validationNotice?: string }> {
    const userContext = input.userContext;
    const args = {
      threadId: input.threadId,
      modelThreadId: input.modelThreadId,
      scanId: input.scanId || undefined,
      targetPath: input.targetPath || undefined,
      projectConfigPath: input.projectConfigPath,
      scope: input.scope || undefined,
      confirmedConcurrentScanId: input.confirmedConcurrentScanIds?.slice(),
      userContextStdin: Boolean(userContext),
      claimToken: input.handoffClaimToken || undefined,
      model: input.model || undefined,
      reasoningEffort: input.reasoningEffort || undefined,
      serviceTier: input.serviceTier,
      scanRoot: input.scanRoot,
      workflowVersion: WORKFLOW_VERSION,
    };
    const initial = {
      ...args,
      joinOnly: input.projectConfigPath !== undefined,
    };
    let result = await this.saved("begin-deep-scan", initial, userContext);
    if (
      input.projectConfigPath !== undefined &&
      typeof result.newScanTarget === "string"
    ) {
      const project = await readDeepScanProjectConfig(
        input.projectConfigPath,
        result.newScanTarget,
      );
      if (project?.validation)
        validationProviderFromConfiguration(project.validation);
      result = await this.saved(
        "begin-deep-scan",
        {
          ...args,
          targetPath: input.scanId ? undefined : result.newScanTarget,
          deepScanProjectJson: JSON.stringify(project),
        },
        userContext,
      );
    }
    if (
      result.confirmationRequired === true &&
      Array.isArray(result.otherRunningDeepScans)
    )
      throw new ConcurrentDeepScanConfirmation(result.otherRunningDeepScans);
    const run = parseDeepScan(result);
    const startDisposition = result.startDisposition;
    if (startDisposition !== "created" && startDisposition !== "joined") {
      throw new Error(
        "Codex Security workbench returned an invalid Deep Scan start disposition.",
      );
    }
    if (result.validationProviderConfiguration !== undefined) {
      const validationNotice = await bindValidationProviderConfiguration(
        run.scanId,
        result.validationProviderConfiguration as ValidationProviderConfiguration,
        startDisposition === "created",
        input.projectConfigPath === undefined
          ? undefined
          : {
              file: input.projectConfigPath,
              target: run.targetPath,
              mode: "deep",
            },
      );
      if (validationNotice) return { ...run, validationNotice };
    }
    return run;
  }

  async get(scanId: string, threadId: string): Promise<DeepScanRunState> {
    const run = parseDeepScan(
      await this.saved("get-deep-scan", { scanId, threadId }),
    );
    const lease = this.coordinatorLeases.get(scanId);
    if (lease && leaseLost(run, lease)) this.coordinatorLeases.delete(scanId);
    return run;
  }

  async claimCoordinator(
    input: DeepScanCoordinatorLeaseInput,
  ): Promise<DeepScanCoordinatorClaim> {
    const { scanId, threadId, handoffClaimToken } = input;
    const result = await this.saved("claim-deep-scan-coordinator", {
      scanId,
      threadId,
      coordinatorGeneration: this.coordinatorGeneration(scanId),
      claimToken: handoffClaimToken || undefined,
    });
    const run = parseDeepScan(result);
    const disposition = result.coordinatorDisposition;
    if (disposition === "observing") return { run, acquired: false };
    if (disposition !== "claimed" && disposition !== "adopted")
      throw new Error(
        "Codex Security workbench returned an invalid coordinator disposition.",
      );
    const { scanDir, coordinatorGeneration: generation } = run;
    if (!generation || generation <= 1)
      throw new Error(
        "Codex Security workbench returned an invalid coordinator lease.",
      );
    this.coordinatorLeases.set(scanId, {
      scanId,
      threadId,
      handoffClaimToken,
      scanDir,
      generation,
    });
    return { run, acquired: true };
  }

  async heartbeatCoordinator(
    input: DeepScanCoordinatorLeaseInput,
  ): Promise<Pick<DeepScanRunState, "coordinatorGeneration" | "updatedAt">> {
    const lease = this.coordinatorLeases.get(input.scanId);
    if (!lease)
      throw new Error(
        "A coordinator heartbeat requires a claimed Deep Scan lease.",
      );
    if (
      input.threadId !== lease.threadId ||
      input.handoffClaimToken !== lease.handoffClaimToken
    )
      throw new Error(
        "Deep Scan coordinator lease belongs to another continuation.",
      );
    const heartbeat = {
      coordinatorGeneration: lease.generation,
      updatedAt: new Date().toISOString(),
    };
    await writeJsonAtomic(
      join(
        lease.scanDir,
        "artifacts",
        "deep_discovery",
        `coordinator-heartbeat-${lease.generation}.json`,
      ),
      heartbeat,
    );
    return heartbeat;
  }

  async updateWorker(
    update: DeepScanWorkerMutation,
  ): Promise<PersistedDeepScanWorker> {
    const result = await this.saved("upsert-deep-scan-worker", {
      scanId: update.scanId,
      workerId: update.id,
      kind: update.kind,
      status: update.status,
      promptPath: update.promptPath,
      artifactDir: update.artifactDir,
      attempt: update.attempt,
      coordinatorGeneration: this.coordinatorGeneration(update.scanId),
      resultManifestPath: update.resultManifestPath || undefined,
      sdkThreadId: update.threadId || undefined,
      errorMessage: update.error || undefined,
      terminalFailure: update.terminalFailure,
      replaceableFailureKind: update.replaceableFailureKind,
    });
    return parseWorker(result, update.id);
  }

  async recordIteration(input: {
    scanId: string;
    id: string;
    workerIds: string[];
    resultPath: string;
    noNewStreak: number;
    consecutiveErrors: number;
  }): Promise<DeepScanRunState> {
    return parseDeepScan(
      await this.saved("record-deep-scan-iteration", {
        scanId: input.scanId,
        workerId: input.id,
        inputWorkerId: [...input.workerIds],
        resultManifestPath: input.resultPath,
        noNewStreak: input.noNewStreak,
        consecutiveErrors: input.consecutiveErrors,
        coordinatorGeneration: this.coordinatorGeneration(input.scanId),
      }),
    );
  }

  async finish(input: {
    scanId: string;
    reason: DeepScanTerminalReason;
    manifestPath: string;
    stagedManifestPath?: string;
    omittedWorkerIds: string[];
  }): Promise<DeepScanRunState> {
    return parseDeepScan(
      await this.saved("finish-deep-scan", {
        scanId: input.scanId,
        coordinatorGeneration: this.coordinatorGeneration(input.scanId),
        terminalReason: input.reason,
        manifestPath: input.manifestPath,
        stagedManifestPath: input.stagedManifestPath || undefined,
        omittedWorkerId: [...input.omittedWorkerIds],
      }),
    );
  }

  async fail(
    scanId: string,
    message: string,
    status: "failed" | "interrupted" = "failed",
    manifestPath?: string,
  ): Promise<DeepScanRunState> {
    return parseDeepScan(
      await this.saved("fail-deep-scan", {
        scanId,
        coordinatorGeneration: this.coordinatorGeneration(scanId),
        message,
        manifestPath: manifestPath || undefined,
        deepStatus: status === "interrupted" ? status : undefined,
      }),
    );
  }

  async recordStoppedPublicationFailure(
    scanId: string,
    message: string,
    coordinatorGeneration?: number,
  ): Promise<DeepScanRunState> {
    return parseDeepScan(
      await this.saved("record-deep-scan-publication-failure", {
        scanId,
        coordinatorGeneration:
          coordinatorGeneration ?? this.coordinatorGeneration(scanId),
        message,
      }),
    );
  }

  async startDiscovery(
    scanId: string,
    handoffClaimToken?: string,
  ): Promise<void> {
    await this.saved("update-progress", {
      scanId,
      coordinatorGeneration: this.coordinatorGeneration(scanId),
      claimToken: handoffClaimToken || undefined,
      phase: "discovery",
    });
  }

  coordinatorGeneration(scanId: string): number | undefined {
    return this.coordinatorLeases.get(scanId)?.generation;
  }

  /**
   * Run mutations in call order. Callers receive their own operation's result
   * or error, while the stored tail always resolves so one failed write cannot
   * prevent later persistence or cleanup from reaching the workbench.
   *
   * This orders one Node store instance; SQLite still provides transactions for
   * other workbench processes. Reads remain concurrent and observe a committed
   * state before or after each mutation.
   */
  private enqueueWrite(
    request: Mutation,
    run: () => Promise<JsonObject>,
  ): Promise<JsonObject> {
    const operation = this.writeTail.then(async () => {
      try {
        return RETRYABLE_PERSISTENCE_COMMANDS.has(request.operation)
          ? await this.runIdempotentPersistence(request, run)
          : await run();
      } catch (error) {
        const { scanId } = request;
        const lease = scanId ? this.coordinatorLeases.get(scanId) : undefined;
        if (lease && isStaleCoordinatorGenerationError(error)) {
          // Diagnostics can contain paths or user text; only state establishes ownership.
          const current = await this.get(lease.scanId, lease.threadId).catch(
            () => undefined,
          );
          if (current && leaseLost(current, lease)) {
            throw new DeepScanOwnershipChangedError(current, error);
          }
        }
        throw error;
      }
    });
    this.writeTail = operation.then(
      () => undefined,
      () => undefined,
    );
    return operation;
  }

  /** Replay only existing, same-identity workbench mutations after transient failures. */
  private async runIdempotentPersistence(
    request: Mutation,
    run: () => Promise<JsonObject>,
  ): Promise<JsonObject> {
    const startedAt = Date.now();
    for (let attempt = 1; ; attempt += 1) {
      try {
        return await run();
      } catch (error) {
        if (!isTransientPersistenceError(error)) {
          throw error;
        }
        if (attempt === MAX_IDEMPOTENT_PERSISTENCE_ATTEMPTS) {
          throw persistenceFailure(
            request,
            error,
            attempt,
            Math.max(0, Date.now() - startedAt),
          );
        }
        const delayMs =
          PERSISTENCE_RETRY_BASE_DELAY_MS * 3 ** (attempt - 1) +
          Math.floor(Math.random() * PERSISTENCE_RETRY_BASE_DELAY_MS);
        await delay(delayMs);
      }
    }
  }
}

export function isTransientPersistenceError(error: unknown): boolean {
  if (error instanceof DeepScanNonRetryableError) return false;

  const records = persistenceErrorRecords(error);
  for (const record of records) {
    if (
      record.name === "AbortError" ||
      record.name === "CanceledError" ||
      record.name === "DeepScanNonRetryableError" ||
      record.code === "ABORT_ERR"
    ) {
      return false;
    }
    if (
      typeof record.code === "string" &&
      /^SQLITE_(?:CORRUPT|NOTADB|READONLY|AUTH|PERM|CONSTRAINT|MISUSE|CANTOPEN|FULL)(?:_[A-Z]+)?$/i.test(
        record.code,
      )
    ) {
      return false;
    }
    for (const diagnostic of [record.message, record.stderr]) {
      if (typeof diagnostic !== "string") continue;
      if (
        /\bSQLITE_(?:CORRUPT|NOTADB|READONLY|AUTH|PERM|CONSTRAINT|MISUSE|CANTOPEN|FULL)(?:_[A-Z]+)?\b/i.test(
          diagnostic,
        ) ||
        /\b(?:database disk image is malformed|file is not a database|no such table|attempt to write a readonly database|permission denied|operation not permitted)\b/i.test(
          diagnostic,
        )
      ) {
        return false;
      }
    }
  }

  for (const record of records) {
    // A committed workbench mutation can lose or truncate its JSON stdout.
    if (record.name === "SyntaxError") return true;
    if (
      typeof record.code === "string" &&
      /^(?:SQLITE_BUSY(?:_[A-Z]+)?|SQLITE_LOCKED(?:_[A-Z]+)?|SQLITE_IOERR(?:_[A-Z]+)?|EAGAIN|EBUSY|EINTR|ETIMEDOUT|ETIME)$/i.test(
        record.code,
      )
    ) {
      return true;
    }
    if (record.killed === true && typeof record.signal === "string") {
      return true;
    }
    for (const diagnostic of [record.message, record.stderr]) {
      if (typeof diagnostic !== "string") continue;
      if (
        /\bSQLITE_(?:BUSY|LOCKED|IOERR)(?:_[A-Z]+)?\b/i.test(diagnostic) ||
        /\bdatabase(?: table| schema)? is (?:locked|busy)\b/i.test(
          diagnostic,
        ) ||
        /\bsqlite3\.OperationalError:\s*disk I\/O error\b/i.test(diagnostic) ||
        /\b(?:timed? out|deadline exceeded)\b/i.test(diagnostic)
      ) {
        return true;
      }
    }
  }
  return false;
}

function persistenceErrorRecords(error: unknown): JsonObject[] {
  const records: JsonObject[] = [];
  const observed = new Set<object>();
  let current = error;
  for (let index = 0; index < 4; index += 1) {
    if (
      typeof current !== "object" ||
      current === null ||
      observed.has(current)
    )
      break;
    observed.add(current);
    const record = current as JsonObject;
    records.push(record);
    current = record.cause;
  }
  return records;
}
