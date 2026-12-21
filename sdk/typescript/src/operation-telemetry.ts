import { createHash, randomUUID } from "node:crypto";
import { appendFile, mkdir, readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { SCAN_MODES } from "./scan-modes.js";
import type { ScanUsageMeasurement } from "./cost.js";
import { writeAtomicJson } from "./publication-state.js";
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
import { isNonEmptyString } from "./value.js";
import { VERSION } from "./version.js";

const commands = [
  "scan",
  "patch",
  "validate",
  "policy",
  "verify-fix",
  "assess-patch-risk",
  "exploitability",
  "exploitability check", // Older local journals.
] as const;
const outcomes = ["completed", "failed", "canceled", "unresolved"] as const;
const failureCategories = [
  "configuration",
  "authentication",
  "input",
  "budget",
  "execution",
  "canceled",
] as const;
export type OperationOutcome = (typeof outcomes)[number];
export type OperationFailureCategory = (typeof failureCategories)[number];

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
  command: (typeof commands)[number];
  surface: "cli" | "sdk";
  packageVersion: string;
  mode?: "standard" | "deep" | "multi-pass";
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
          const { operationId, usageScopeId } = JSON.parse(
            await readFile(
              this.#bindingPath(this.#options.resumeScanId),
              "utf8",
            ),
          ) as { operationId?: string; usageScopeId?: string };
          const hasOperation = typeof operationId === "string";
          const hasScope = isNonEmptyString(usageScopeId);
          if (hasOperation) this.operationId = operationId;
          if (hasScope) this.#usageScopeId = usageScopeId;
          if (!hasOperation || !hasScope)
            throw new Error("Invalid scan telemetry binding.");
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
      // A concurrent resume must never read a truncated cumulative usage scope.
      await writeAtomicJson(this.#bindingPath(scanId), {
        ...this.context,
        usageScopeId: this.#usageScopeId,
      });
    } catch (error) {
      this.#error(error);
    }
  }

  describe(metadata: Readonly<Record<string, string>>): void {
    this.#runtime = {
      pluginVersion: metadata["codex_security_plugin_version"],
      providerFamily: metadata["codex_security_provider"],
    };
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

const count = z.int().nonnegative();
const amount = z.number().nonnegative();
const timestamp = z.iso.datetime({ offset: true });
const rates = z.looseObject({
  input: amount,
  cacheRead: amount,
  cacheWrite: amount,
  output: amount,
});
const cost = z.looseObject({
  model: z.string(),
  inputTokens: count,
  cachedInputTokens: count,
  cacheWriteInputTokens: count,
  cacheWriteInputTokensReported: z.boolean().exactOptional(),
  outputTokens: count,
  estimatedUsd: amount,
  estimatedUsdRange: z
    .looseObject({
      min: amount,
      max: amount.nullable(),
      context: z.literal("unknown"),
    })
    .exactOptional(),
  pricing: z
    .looseObject({
      source: z.string(),
      asOf: z.string(),
      serviceTier: z.literal("standard"),
      context: z.literal("short"),
      usdPerMillionTokens: rates,
      longContextUsdPerMillionTokens: rates.exactOptional(),
    })
    .exactOptional(),
});
const usage = z.looseObject({
  input_tokens: count,
  cached_input_tokens: count,
  cache_write_input_tokens: count,
  cache_write_input_tokens_reported: z.boolean().exactOptional(),
  output_tokens: count,
  reasoning_output_tokens: count,
  total_tokens: count,
});
const measurement = z.looseObject({
  coverage: z.enum(["complete", "partial", "unavailable"]),
  // Preserve available tokens even when older receipts lack a usable price.
  cost: cost.nullable().catch(null),
  usage: usage.nullable().default(null),
  observedAt: timestamp,
  threadCount: count,
  missingThreadCount: count,
  coverageScope: z.array(z.string()).exactOptional(),
  warnings: z.array(z.string()).exactOptional(),
});
// A price-only stub with no valid price or usage still identifies an attempt.
// Leave its measurement absent instead of inventing thread counts or timestamps.
const emptyMeasurement = measurement
  .partial({ observedAt: true, threadCount: true, missingThreadCount: true })
  .refine((m) => m.usage === null && m.cost === null)
  .transform(() => undefined);

const id = z.string().min(1);
const receipt = z.looseObject({
  schemaVersion: z.literal(1),
  eventId: id,
  operationId: z.string(), // Caller-provided IDs may be empty.
  attemptId: id,
  parentAttemptId: z.string().exactOptional(),
  usageScopeId: id,
  occurredAt: timestamp,
  observedAt: timestamp,
  command: z.enum(commands),
  surface: z.enum(["cli", "sdk"]),
  packageVersion: z.string().min(1),
  mode: z.enum([...SCAN_MODES, "multi-pass"]).exactOptional(),
  // Older receipts without this flag were counted as initial attempts.
  resumed: z.boolean().default(false),
  reusedResult: z.boolean().exactOptional(),
  failureCategory: z.enum(failureCategories).exactOptional(),
  durationMs: amount.exactOptional(),
  measurement: measurement.or(emptyMeasurement).exactOptional(),
  findingCount: count.exactOptional(),
  reviewedSurfaceCount: count.exactOptional(),
  deferredCount: count.exactOptional(),
  pluginVersion: z.string().exactOptional(),
  providerFamily: z.string().exactOptional(),
  validationDisposition: z
    .enum(["reportable", "suppressed", "not_applicable", "deferred"])
    .exactOptional(),
  artifactComplete: z.boolean().exactOptional(),
  collection: z.looseObject({ persisted: count, writeFailures: count }),
});
const savedEvent = z.discriminatedUnion("type", [
  receipt.extend({
    type: z.literal("attempt_started"),
    outcome: z.never().exactOptional(),
  }),
  receipt.extend({
    type: z.literal("attempt_finished"),
    outcome: z.enum(outcomes),
  }),
]);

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
        const raw: unknown = JSON.parse(line);
        const { measurement, ...event } = savedEvent.parse(raw);
        events.push(
          measurement === undefined ? event : { ...event, measurement },
        );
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
  // A damaged binding can assign multiple operation IDs to the same scope.
  // Join them before counting, including retries under any of those IDs.
  const aliases = new Map<string, string>();
  function root(id: string): string {
    let current = id;
    while (aliases.has(current)) current = aliases.get(current)!;
    if (id !== current) aliases.set(id, current);
    return current;
  }
  const origins = new Map<string, OperationTelemetryEvent>();
  for (const event of attempts.values()) {
    if (event.reusedResult === true) continue;
    const origin = origins.get(event.usageScopeId);
    if (origin) {
      const from = root(event.operationId);
      const to = root(origin.operationId);
      if (from !== to) aliases.set(from, to);
    }
    if (!origin || event.resumed !== true)
      origins.set(event.usageScopeId, event);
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
    outcomes[event.outcome ?? "unresolved"]++;
    if (event.durationMs !== undefined) durationMs.push(event.durationMs);
    if (event.reusedResult === true) {
      reusedAttempts++;
      continue;
    }
    const origin = origins.get(event.usageScopeId)!;
    const operationId = root(event.operationId);
    operations.set(
      operationId,
      operations.get(operationId) === true || event.outcome === "completed",
    );
    usageCoverage[event.measurement?.coverage ?? "unavailable"]++;
    const estimate = event.measurement?.cost?.estimatedUsd;
    const priced = amount.validate(estimate);
    if (priced) pricedAttempts++;
    // Without the initial attempt, resumed usage may overlap another scope.
    if (origin.resumed === true) continue;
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
    if (priced) {
      costsByScope.set(
        event.usageScopeId,
        Math.max(costsByScope.get(event.usageScopeId) ?? 0, estimate),
      );
    }
  }
  let tokenSum = 0;
  for (const tokens of tokensByScope.values()) tokenSum += tokens;
  const observedTokens = Number.isSafeInteger(tokenSum) ? tokenSum : null;
  const newAttempts = attempts.size - reusedAttempts;
  const complete =
    newAttempts > 0 &&
    usageCoverage.complete === newAttempts &&
    measuredAttempts === newAttempts;
  for (const cost of costsByScope.values()) observedCostUsd += cost;
  return {
    operations: operations.size,
    successfulOperations: [...operations.values()].filter(Boolean).length,
    attempts: attempts.size,
    outcomes,
    usageCoverage,
    durationMs,
    observedTokens,
    totalTokens: complete ? observedTokens : null,
    observedCostUsd,
    totalEstimatedCostUsd:
      complete &&
      pricedAttempts === newAttempts &&
      costsByScope.size === origins.size
        ? observedCostUsd
        : null,
    pricedAttempts,
    reusedAttempts,
    duplicates,
  };
}
