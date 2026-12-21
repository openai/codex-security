import { nodeErrorCode } from "./record.js";
import { createHash, randomUUID } from "node:crypto";
import {
  appendFile,
  link,
  mkdir,
  readFile,
  readdir,
  unlink,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { SCAN_MODES } from "./scan-modes.js";
import type { ScanUsageMeasurement } from "./cost.js";
import { writeAtomicJson } from "./publication-state.js";
import {
  canonicalConfigPath,
  expandHomeForLookup,
  requireOutputOutsideRepositories,
  requireSecureOutputAncestry,
  resolveParentTraversal,
} from "./runtime.js";
import { gitProtectionRoots, nullIfMissingFile } from "./targets.js";
import {
  isSafeNonNegativeInteger,
  normalizeTokenUsage,
} from "./token-usage.js";
import { isNonEmptyString } from "./value.js";
import { VALIDATION_DISPOSITIONS } from "./finding-store.js";
import {
  costRange,
  pricingFields,
  scanCostEstimate,
  tokenRates,
} from "./scan-cost-schema.js";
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
export interface OperationTelemetryEvent extends z.output<
  typeof receiptFields
> {
  /** Resumed scans share a cumulative measurement scope; never sum those receipts. */
  usageScopeId: string;
  /** True when this call returned a saved result without starting new work. */
  reusedResult?: boolean;
  type: "attempt_started" | "attempt_finished";
  outcome?: OperationOutcome;
  measurement?: Readonly<ScanUsageMeasurement>;
}

export interface OperationTelemetryOptions {
  directory: string;
  protectedRepository?: string;
  protectedOutput?: string;
  command: OperationTelemetryEvent["command"];
  surface: OperationTelemetryEvent["surface"];
  mode?: OperationTelemetryEvent["mode"];
  resumeScanId?: string;
  deferPersistence?: "paths" | "workflow";
  context?: { operationId: string; parentAttemptId?: string };
  onEvent?: (event: Readonly<OperationTelemetryEvent>) => void;
  onError?: (error: unknown) => void;
}

const finishDetails = [
  "failureCategory",
  "findingCount",
  "artifactComplete",
  "reviewedSurfaceCount",
  "deferredCount",
  "validationDisposition",
] as const;

const reviewBinding = z.object({ operationId: z.uuidv4() });
const scanBinding = reviewBinding.extend({ usageScopeId: z.uuidv4() });

interface PersistenceInputs {
  output?: string;
  bindingId?: string;
  sources?: readonly string[];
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
  #pendingStart?: string;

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
    if (this.#options.deferPersistence) {
      // Keep only the observation time. Host annotations must stay off disk.
      this.#pendingStart = new Date().toISOString();
      if (this.#options.deferPersistence === "paths")
        this.#notify(
          this.#event("attempt_started", { observedAt: this.#pendingStart }),
        );
      return;
    }
    await this.#preparePersistence();
    await this.#emit("attempt_started");
  }

  /** Callers establish repository and artifact protection before any writes. */
  async activatePersistence(
    protectedRoots: readonly string[],
    inputs?: PersistenceInputs,
  ): Promise<void> {
    const observedAt = this.#pendingStart;
    if (observedAt === undefined) return;
    this.#pendingStart = undefined;
    await this.#preparePersistence(protectedRoots, inputs);
    const start = this.#event("attempt_started", { observedAt });
    if (this.#ready) await this.#persist(start);
    if (this.#options.deferPersistence === "workflow") this.#notify(start);
  }

  async #preparePersistence(
    additionalRoots: readonly string[] = [],
    inputs?: PersistenceInputs,
  ): Promise<void> {
    try {
      const protectedRoots = [...additionalRoots];
      const protect = async (
        path: string,
        options?: { allowMissing: boolean },
      ) => {
        protectedRoots.push(await canonicalConfigPath(path));
        // A symlink followed by ".." may select a different physical directory.
        const physical = await resolveParentTraversal(path, options);
        if (physical !== path)
          protectedRoots.push(await canonicalConfigPath(physical));
      };
      for (const output of [this.#options.protectedOutput, inputs?.output]) {
        if (output !== undefined) await protect(output, { allowMissing: true });
      }
      for (const source of [
        this.#options.protectedRepository,
        ...(inputs?.sources?.map((path) => expandHomeForLookup(path)) ?? []),
      ]) {
        if (source === undefined) continue;
        await protect(source);
        protectedRoots.push(...(await gitProtectionRoots(source)));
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
      const bindingId = this.#options.resumeScanId ?? inputs?.bindingId;
      if (bindingId !== undefined) await this.#restoreBinding(bindingId);
    } catch (error) {
      this.#error(error);
    }
  }

  async #restoreBinding(bindingId: string): Promise<void> {
    const path = this.#bindingPath(bindingId);
    const review = this.#options.command === "validate";
    let data = await readFile(path, "utf8").catch(nullIfMissingFile);
    if (data === null && review) data = await this.#claimReview(path);
    if (data === null) return;
    // Native resume can still use either half of an incomplete binding.
    if (this.#options.resumeScanId !== undefined) {
      const { operationId, usageScopeId } = JSON.parse(data);
      const hasOperation = typeof operationId === "string";
      const hasScope = isNonEmptyString(usageScopeId);
      if (hasOperation) this.operationId = operationId;
      if (hasScope) this.#usageScopeId = usageScopeId;
      if (!hasOperation || !hasScope)
        throw new Error("Invalid scan telemetry binding.");
      return;
    }
    const schema = review ? reviewBinding : scanBinding;
    const saved = schema.safeParse(JSON.parse(data)).data;
    if (!saved) throw new Error("Invalid operation telemetry binding.");
    this.operationId = saved.operationId;
  }

  // Publish the complete review ID once, even when two clients arrive together.
  async #claimReview(path: string): Promise<string | null> {
    const temporary = join(this.#directory, `${this.attemptId}.tmp`);
    await writeFile(temporary, JSON.stringify(this.#bindingContents()), {
      mode: 0o600,
      flag: "wx",
    });
    try {
      await link(temporary, path);
      return null;
    } catch (error) {
      if (nodeErrorCode(error) !== "EEXIST") throw error;
      return await readFile(path, "utf8");
    } finally {
      await unlink(temporary);
    }
  }

  #bindingContents() {
    return this.#options.command === "scan"
      ? { ...this.context, usageScopeId: this.#usageScopeId }
      : { operationId: this.operationId };
  }

  async bindOperation(bindingId: string): Promise<void> {
    if (!this.#ready) return;
    try {
      // A concurrent resume must never read a truncated cumulative usage scope.
      await writeAtomicJson(
        this.#bindingPath(bindingId),
        this.#bindingContents(),
      );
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
    details: Pick<OperationTelemetryEvent, (typeof finishDetails)[number]> = {},
  ): Promise<void> {
    if (this.#finished) return;
    this.#finished = true;
    if (this.#pendingStart && this.#options.deferPersistence === "workflow")
      this.#notify(
        this.#event("attempt_started", { observedAt: this.#pendingStart }),
      );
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

  #bindingPath(bindingId: string): string {
    return join(
      this.#directory,
      `${createHash("sha256").update(bindingId).digest("hex")}.binding.json`,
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

  #event(
    type: OperationTelemetryEvent["type"],
    details: Partial<OperationTelemetryEvent> = {},
  ): OperationTelemetryEvent {
    const time = new Date().toISOString();
    return {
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
  }

  async #emit(
    type: OperationTelemetryEvent["type"],
    details?: Partial<OperationTelemetryEvent>,
  ): Promise<void> {
    const event = this.#event(type, details);
    if (this.#ready) await this.#persist(event);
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
// Preserve journal extensions. Invalid pricing leaves the event unpriced.
const rates = tokenRates.loose();
const cost = scanCostEstimate.safeExtend({
  cacheWriteInputTokensReported: z.boolean().exactOptional(),
  estimatedUsdRange: costRange.loose().exactOptional(),
  pricing: z
    .looseObject({
      ...pricingFields,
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
const receiptFields = z.object({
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
  findingCount: count.exactOptional(),
  reviewedSurfaceCount: count.exactOptional(),
  deferredCount: count.exactOptional(),
  pluginVersion: z.string().exactOptional(),
  providerFamily: z.string().exactOptional(),
  validationDisposition: z.enum(VALIDATION_DISPOSITIONS).exactOptional(),
  artifactComplete: z.boolean().exactOptional(),
  collection: z.object({ persisted: count, writeFailures: count }),
});
const receipt = z.looseObject({
  ...receiptFields.shape,
  collection: receiptFields.shape.collection.loose(),
  measurement: measurement.or(emptyMeasurement).exactOptional(),
});
const savedEvent = z.discriminatedUnion("type", [
  receipt
    .extend({
      type: z.literal("attempt_started"),
      outcome: z.never().exactOptional(),
      durationMs: z.never().exactOptional(),
      reusedResult: z.never().exactOptional(),
      measurement: z.never().exactOptional(),
    })
    .refine((event) =>
      // Legacy starts can carry a validation disposition.
      finishDetails.every(
        (field) =>
          field === "validationDisposition" || event[field] === undefined,
      ),
    ),
  receipt.extend({
    type: z.literal("attempt_finished"),
    outcome: z.enum(outcomes),
  }),
]);

function parseReceipt(value: unknown): OperationTelemetryEvent | undefined {
  const parsed = savedEvent.safeParse(value);
  if (!parsed.success) return;
  const { measurement, ...event } = parsed.data;
  return measurement === undefined ? event : { ...event, measurement };
}

/** Read durable receipts, retaining explicit evidence of truncated/corrupt records. */
export async function readOperationTelemetry(stateDirectory: string): Promise<{
  events: OperationTelemetryEvent[];
  parseFailures: number;
}> {
  const directory = join(stateDirectory, "telemetry");
  const events: OperationTelemetryEvent[] = [];
  let parseFailures = 0;
  const names = (await readdir(directory).catch(nullIfMissingFile)) ?? [];
  for (const name of names.filter((name) => name.endsWith(".jsonl")).sort()) {
    for (const line of (await readFile(join(directory, name), "utf8")).split(
      "\n",
    )) {
      if (!line) continue;
      try {
        const event = parseReceipt(JSON.parse(line));
        if (event) events.push(event);
        else parseFailures++;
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
  for (const candidate of events) {
    const event = parseReceipt(candidate);
    if (!event) continue;
    if (seen.has(event.eventId)) {
      duplicates++;
      continue;
    }
    seen.add(event.eventId);
    // Each attempt settles once. A late cancellation cannot undo completion.
    if (attempts.get(event.attemptId)?.type !== "attempt_finished")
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
