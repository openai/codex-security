import { createHash, randomUUID } from "node:crypto";
import {
  appendFile,
  mkdir,
  readFile,
  readdir,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import type { ScanUsageMeasurement } from "./cost.js";
import {
  canonicalConfigPath,
  requireOutputOutsideRepositories,
  requireSecureOutputAncestry,
} from "./runtime.js";
import { gitProtectionRoots } from "./targets.js";
import {
  isSafeNonNegativeInteger,
  normalizeTokenUsage,
} from "./token-usage.js";
import { VERSION } from "./version.js";

export type OperationOutcome =
  "completed" | "failed" | "canceled" | "unresolved";
export type OperationFailureCategory =
  | "configuration"
  | "authentication"
  | "input"
  | "budget"
  | "execution"
  | "canceled";

/** Content-free operational receipts. IDs are for joins, never metric labels. */
export interface OperationTelemetryEvent {
  schemaVersion: 1;
  eventId: string;
  operationId: string;
  attemptId: string;
  parentAttemptId?: string;
  /** Resumed scans share a cumulative measurement scope; never sum those receipts. */
  usageScopeId: string;
  occurredAt: string;
  observedAt: string;
  type: "attempt_started" | "attempt_finished";
  command:
    | "scan"
    | "patch"
    | "validate"
    | "policy"
    | "verify-fix"
    | "assess-patch-risk"
    | "exploitability"
    | "exploitability check"; // Older local journals.
  surface: "cli" | "sdk";
  packageVersion: string;
  mode?: "standard" | "deep";
  resumed: boolean;
  /** True when this call returned a saved result without starting new work. */
  reusedResult?: boolean;
  outcome?: OperationOutcome;
  failureCategory?: OperationFailureCategory;
  durationMs?: number;
  measurement?: Readonly<ScanUsageMeasurement>;
  findingCount?: number;
  reviewedSurfaceCount?: number;
  deferredCount?: number;
  pluginVersion?: string;
  providerFamily?: string;
  validationDisposition?:
    "reportable" | "suppressed" | "not_applicable" | "deferred";
  artifactComplete?: boolean;
  collection: { persisted: number; writeFailures: number };
}

interface OperationTelemetryOptions {
  directory: string;
  protectedRepository?: string;
  protectedOutput?: string;
  command: OperationTelemetryEvent["command"];
  surface: OperationTelemetryEvent["surface"];
  mode?: OperationTelemetryEvent["mode"];
  resumeScanId?: string;
  deferPersistence?: boolean;
  context?: { operationId: string; parentAttemptId?: string };
  onEvent?: (event: Readonly<OperationTelemetryEvent>) => void;
  onError?: (error: unknown) => void;
}

/** Local journal only. Export, acknowledgement and retention belong to the host. */
export class OperationTelemetry {
  readonly attemptId = randomUUID();
  operationId: string;
  measurement: Readonly<ScanUsageMeasurement> | undefined;
  reusedResult = false;
  nativeTurnFailed = false;
  readonly #started = performance.now();
  readonly #startedAt = new Date().toISOString();
  readonly #options: OperationTelemetryOptions;
  readonly #directory: string;
  readonly #collection = { persisted: 0, writeFailures: 0 };
  #ready = false;
  #runtime: Pick<OperationTelemetryEvent, "pluginVersion" | "providerFamily"> =
    {};
  #finished = false;
  #usageScopeId: string = this.attemptId;
  #pendingStart: OperationTelemetryEvent | undefined;

  constructor(options: OperationTelemetryOptions) {
    this.#options = options;
    this.operationId = options.context?.operationId ?? randomUUID();
    this.#directory = join(options.directory, "telemetry");
  }

  get context() {
    return {
      operationId: this.operationId,
      attemptId: this.attemptId,
      ...(this.#options.context?.parentAttemptId === undefined
        ? {}
        : { parentAttemptId: this.#options.context.parentAttemptId }),
    };
  }

  async start(): Promise<void> {
    if (!this.#options.deferPersistence) await this.#preparePersistence();
    await this.#emit("attempt_started");
  }

  /** Callers establish repository and artifact protection before any writes. */
  async activatePersistence(
    protectedRoots: readonly string[],
    savedOutput?: string,
  ): Promise<void> {
    const pending = this.#pendingStart;
    if (pending === undefined || this.#finished) return;
    this.#pendingStart = undefined;
    await this.#preparePersistence(protectedRoots, savedOutput);
    const event = {
      ...pending,
      ...this.context,
      usageScopeId: this.#usageScopeId,
      collection: { ...this.#collection },
    };
    if (this.#ready) await this.#persist(event);
    if (this.#options.resumeScanId !== undefined) this.#notify(event);
  }

  async #preparePersistence(
    additionalRoots: readonly string[] = [],
    savedOutput?: string,
  ): Promise<void> {
    try {
      const protectedRoots = [...additionalRoots];
      for (const output of [this.#options.protectedOutput, savedOutput]) {
        if (output !== undefined)
          protectedRoots.push(await canonicalConfigPath(output));
      }
      if (this.#options.protectedRepository !== undefined) {
        const repository = await canonicalConfigPath(
          this.#options.protectedRepository,
        );
        protectedRoots.push(
          repository,
          ...(await gitProtectionRoots(this.#options.protectedRepository)),
        );
      }
      if (protectedRoots.length > 0) {
        requireOutputOutsideRepositories(
          protectedRoots,
          await canonicalConfigPath(this.#directory),
          "runtime",
        );
      }
      await requireSecureOutputAncestry(this.#directory);
      await mkdir(this.#directory, { recursive: true, mode: 0o700 });
      this.#ready = true;
      if (this.#options.resumeScanId !== undefined) {
        try {
          const saved = JSON.parse(
            await readFile(
              this.#bindingPath(this.#options.resumeScanId),
              "utf8",
            ),
          ) as { operationId: string; usageScopeId: string };
          this.operationId = saved.operationId;
          this.#usageScopeId = saved.usageScopeId;
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ENOENT")
            this.#error(error);
        }
      }
    } catch (error) {
      this.#error(error);
    }
  }

  async bindScan(scanId: string): Promise<void> {
    if (!this.#ready) return;
    try {
      await writeFile(
        this.#bindingPath(scanId),
        JSON.stringify({
          ...this.context,
          usageScopeId: this.#usageScopeId,
        }),
        {
          mode: 0o600,
        },
      );
    } catch (error) {
      this.#error(error);
    }
  }

  describe(
    runtime: Pick<OperationTelemetryEvent, "pluginVersion" | "providerFamily">,
  ): void {
    this.#runtime = runtime;
  }

  async finish(
    outcome: OperationOutcome,
    details: Pick<
      OperationTelemetryEvent,
      | "failureCategory"
      | "findingCount"
      | "artifactComplete"
      | "reviewedSurfaceCount"
      | "deferredCount"
      | "validationDisposition"
    > = {},
  ): Promise<void> {
    if (this.#finished) return;
    this.#finished = true;
    if (this.#pendingStart && this.#options.resumeScanId !== undefined) {
      this.#notify(this.#pendingStart);
    }
    this.#pendingStart = undefined;
    await this.#emit("attempt_finished", {
      outcome,
      reusedResult: this.reusedResult,
      durationMs: Math.max(0, performance.now() - this.#started),
      ...(this.measurement === undefined
        ? {}
        : { measurement: this.measurement }),
      ...this.#runtime,
      ...details,
    });
  }

  #bindingPath(scanId: string): string {
    return join(
      this.#directory,
      `${createHash("sha256").update(scanId).digest("hex")}.binding.json`,
    );
  }

  #error(error: unknown): void {
    this.#collection.writeFailures++;
    try {
      this.#options.onError?.(error);
    } catch {}
  }

  async #persist(event: OperationTelemetryEvent): Promise<void> {
    // Include this append in the durable receipt, then commit the count on success.
    event.collection.persisted++;
    try {
      await appendFile(
        join(this.#directory, `${this.attemptId}.jsonl`),
        `${JSON.stringify(event)}\n`,
        { mode: 0o600 },
      );
      this.#collection.persisted++;
    } catch (error) {
      this.#error(error);
      event.collection = { ...this.#collection };
    }
  }

  async #emit(
    type: OperationTelemetryEvent["type"],
    details: Partial<OperationTelemetryEvent> = {},
  ): Promise<void> {
    const time = new Date().toISOString();
    const event: OperationTelemetryEvent = {
      schemaVersion: 1,
      eventId: `${this.attemptId}:${type}`,
      ...this.context,
      usageScopeId: this.#usageScopeId,
      occurredAt: type === "attempt_started" ? this.#startedAt : time,
      observedAt: time,
      type,
      command: this.#options.command,
      surface: this.#options.surface,
      packageVersion: VERSION,
      ...(this.#options.mode === undefined ? {} : { mode: this.#options.mode }),
      resumed: this.#options.resumeScanId !== undefined,
      ...details,
      collection: { ...this.#collection },
    };
    if (this.#ready) await this.#persist(event);
    else if (this.#options.deferPersistence && type === "attempt_started") {
      this.#pendingStart = event;
      // Resume identity is restored only after the caller protects output paths.
      if (this.#options.resumeScanId !== undefined) return;
    }
    this.#notify(event);
  }

  #notify(event: OperationTelemetryEvent): void {
    // Observers cannot delay or fail the operation. Replay uses the same event ID.
    void Promise.resolve()
      .then(() => this.#options.onEvent?.(event))
      .catch(() => {});
  }
}

/** Read durable receipts, retaining explicit evidence of truncated/corrupt records. */
export async function readOperationTelemetry(stateDirectory: string): Promise<{
  events: OperationTelemetryEvent[];
  parseFailures: number;
}> {
  const directory = join(stateDirectory, "telemetry");
  const events: OperationTelemetryEvent[] = [];
  let parseFailures = 0;
  const names = await readdir(directory).catch(
    (error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return [];
      throw error;
    },
  );
  for (const name of names.filter((name) => name.endsWith(".jsonl")).sort()) {
    for (const line of (await readFile(join(directory, name), "utf8")).split(
      "\n",
    )) {
      if (!line) continue;
      try {
        const event = JSON.parse(line) as OperationTelemetryEvent;
        if (
          event.schemaVersion !== 1 ||
          typeof event.eventId !== "string" ||
          typeof event.attemptId !== "string" ||
          typeof event.operationId !== "string" ||
          typeof event.usageScopeId !== "string" ||
          !["attempt_started", "attempt_finished"].includes(event.type) ||
          ((event.type === "attempt_finished" || event.outcome !== undefined) &&
            !["completed", "failed", "canceled", "unresolved"].includes(
              event.outcome ?? "",
            )) ||
          (event.measurement !== undefined &&
            !["complete", "partial", "unavailable"].includes(
              event.measurement?.coverage,
            ))
        ) {
          parseFailures++;
        } else events.push(event);
      } catch {
        parseFailures++;
      }
    }
  }
  return { events, parseFailures };
}

/** Attempts without a terminal receipt remain unresolved, including process loss. */
export function summarizeOperationTelemetry(
  events: readonly OperationTelemetryEvent[],
) {
  const seen = new Set<string>();
  const attempts = new Map<string, OperationTelemetryEvent>();
  let duplicates = 0;
  for (const event of events) {
    if (seen.has(event.eventId)) {
      duplicates++;
      continue;
    }
    seen.add(event.eventId);
    const previous = attempts.get(event.attemptId);
    if (
      previous?.type !== "attempt_finished" ||
      event.type === "attempt_finished"
    )
      attempts.set(event.attemptId, event);
  }
  const operations = new Map<string, boolean>();
  const outcomes = { completed: 0, failed: 0, canceled: 0, unresolved: 0 };
  const usageCoverage = { complete: 0, partial: 0, unavailable: 0 };
  const durationMs: number[] = [];
  let observedCostUsd = 0;
  let pricedAttempts = 0;
  let reusedAttempts = 0;
  let measuredAttempts = 0;
  const tokensByScope = new Map<string, number>();
  const costsByScope = new Map<string, number>();
  for (const event of attempts.values()) {
    operations.set(
      event.operationId,
      operations.get(event.operationId) === true ||
        event.outcome === "completed",
    );
    outcomes[event.outcome ?? "unresolved"]++;
    if (event.durationMs !== undefined) durationMs.push(event.durationMs);
    if (event.reusedResult === true) {
      reusedAttempts++;
      continue;
    }
    usageCoverage[event.measurement?.coverage ?? "unavailable"]++;
    const usage = event.measurement?.usage;
    if (
      usage &&
      isSafeNonNegativeInteger(usage.total_tokens) &&
      normalizeTokenUsage({ ...usage })?.total_tokens === usage.total_tokens
    ) {
      tokensByScope.set(
        event.usageScopeId,
        Math.max(
          tokensByScope.get(event.usageScopeId) ?? 0,
          usage.total_tokens,
        ),
      );
      measuredAttempts++;
    }
    const estimate = event.measurement?.cost?.estimatedUsd;
    if (estimate !== undefined && Number.isFinite(estimate)) {
      costsByScope.set(
        event.usageScopeId,
        Math.max(costsByScope.get(event.usageScopeId) ?? 0, estimate),
      );
      pricedAttempts++;
    }
  }
  let observedTokens = 0;
  for (const tokens of tokensByScope.values()) observedTokens += tokens;
  for (const cost of costsByScope.values()) observedCostUsd += cost;
  return {
    operations: operations.size,
    successfulOperations: [...operations.values()].filter(Boolean).length,
    attempts: attempts.size,
    outcomes,
    usageCoverage,
    durationMs,
    observedTokens: Number.isSafeInteger(observedTokens)
      ? observedTokens
      : null,
    totalTokens:
      measuredAttempts > 0 &&
      measuredAttempts === attempts.size - reusedAttempts &&
      usageCoverage.complete === measuredAttempts &&
      Number.isSafeInteger(observedTokens)
        ? observedTokens
        : null,
    observedCostUsd,
    totalEstimatedCostUsd:
      pricedAttempts > 0 &&
      pricedAttempts === attempts.size - reusedAttempts &&
      usageCoverage.complete === pricedAttempts
        ? observedCostUsd
        : null,
    pricedAttempts,
    reusedAttempts,
    duplicates,
  };
}
