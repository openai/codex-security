import type { ScanLifecycle } from "./api.js";
import { addTokenUsage, savedScanMeasurement } from "./cost.js";
import {
  publicModelLabel,
  type ScanCost,
  type ScanTokenUsage,
} from "./cost-model.js";
import { pricingWarning } from "./observed-runtime.js";
import {
  emptySeverityCounts,
  type OperationTelemetryEvent,
} from "./operation-telemetry.js";
import { asRecord } from "./record.js";
import {
  cyberProgramLabel,
  effortLabel,
  providerFamily,
} from "./runtime-labels.js";
import { origins, sourceKeys } from "./scan-configuration-telemetry.js";
import { SCAN_SEVERITIES } from "./scan-settings.js";
import { unitsToUsd, usdUnits } from "./usd.js";
import { isSafeNonNegativeInteger } from "./value.js";
import { scanPhaseSchema } from "./worker-progress.js";

/** Minimal projection of a saved workbench scan. */
export interface ScanAnalyticsSnapshot {
  lifecycle: ScanLifecycle;
  model?: string | null;
  reasoningEffort?: string | null;
  /** Saved workbench usage, including late reconciliation and worker roles. */
  usage?: unknown;
  cost?: Pick<ScanCost, "estimatedUsd" | "estimatedUsdRange"> | null;
}

function project(
  scan: ScanAnalyticsSnapshot,
  attempts: OperationTelemetryEvent[],
) {
  const { lifecycle } = scan;
  // A resume may have changed the model or budget. Keep the original launch separate.
  attempts.sort((a, b) =>
    String(a.occurredAt).localeCompare(String(b.occurredAt)),
  );
  const config = attempts.find((a) => !a.resumed)?.scanConfiguration;
  const runtime = config?.runtime;
  const saved = asRecord(scan.usage);
  const measured = savedScanMeasurement(saved ?? {});
  const model = runtime?.model ?? scan.model;
  const limits = config?.limits;
  // Pre-release and build suffixes can identify private plugin builds.
  const release = (version: string | null) =>
    version?.match(/^(\d+\.\d+\.\d+)(?:[-+]|$)/u)?.[1] ?? null;
  const amount = (value: number | undefined) =>
    value !== undefined && Number.isFinite(value) ? value : null;
  const roles = asRecord(saved?.["byRole"]);
  const parentTokens = asRecord(roles?.["parent"])?.["totalTokens"];
  const workerTokens = asRecord(roles?.["workers"])?.["totalTokens"];
  return {
    lifecycle,
    attempts,
    measured,
    config,
    cost: pricingWarning(measured.warnings) ? null : scan.cost,
    roleTokens:
      isSafeNonNegativeInteger(parentTokens) &&
      isSafeNonNegativeInteger(workerTokens) &&
      parentTokens + workerTokens === measured.usage?.total_tokens
        ? { parent: parentTokens, workers: workerTokens }
        : null,
    dimensions: {
      surface: lifecycle.surface,
      packageVersion: release(lifecycle.packageVersion),
      pluginVersion: release(lifecycle.pluginVersion),
      mode: lifecycle.mode,
      failureSeverity:
        SCAN_SEVERITIES.find((level) => level === config?.failureSeverity) ??
        null,
      command: origins.find((name) => name === config?.origin) ?? null,
      integration:
        config?.integration === "github_action" ? "github_action" : null,
      target:
        ["repository", "paths", "refs", "working_tree"].find(
          (t) => t === config?.target,
        ) ?? null,
      model: model ? publicModelLabel(model) : null,
      reasoningEffort:
        effortLabel(
          runtime?.reasoningEffort ?? scan.reasoningEffort ?? undefined,
        ) ?? null,
      provider:
        runtime?.providerFamily === undefined
          ? null
          : providerFamily(runtime.providerFamily),
      pricingRoute:
        ["openai", "amazon-bedrock", "gcp", "unknown"].find(
          (p) => p === runtime?.pricingRoute,
        ) ?? null,
      limits: limits
        ? {
            maxTokens: amount(limits.maxTokens),
            maxCostUsd: amount(limits.maxCostUsd),
            costLimitBasis:
              limits.maxCostUsd == null
                ? null
                : limits.costLimitBasis === "upper"
                  ? "upper"
                  : "baseline",
            maxTimeMinutes: amount(limits.maxTimeMinutes),
            workers: amount(limits.workers),
            subagents: amount(limits.subagents),
            maxDiscoveryRuns: amount(limits.maxDiscoveryRuns),
            stopAfterNoNew: amount(limits.stopAfterNoNew),
            stopAfterConsecutiveErrors: amount(
              limits.stopAfterConsecutiveErrors,
            ),
          }
        : null,
      auth:
        [
          "host",
          "command",
          "api_key",
          "stored_credentials",
          "aws_credentials",
        ].find((a) => a === runtime?.authMethod) ?? null,
      daybreak:
        typeof runtime?.daybreak === "boolean" ? runtime.daybreak : null,
      apiKeyCyberAccessEnabled:
        typeof runtime?.apiKeyCyberAccessEnabled === "boolean"
          ? runtime.apiKeyCyberAccessEnabled
          : null,
      serviceTier:
        [
          "auto",
          "default",
          "standard",
          "fast",
          "priority",
          "flex",
          "custom",
        ].find((tier) => tier === runtime?.serviceTier) ?? null,
      requestedProgram: config?.requested?.cyberAccessProgram
        ? cyberProgramLabel(config.requested.cyberAccessProgram)
        : null,
      selectedProgram: runtime?.cyberAccessProgram
        ? cyberProgramLabel(runtime.cyberAccessProgram)
        : null,
      programSource:
        [
          "explicit",
          "discovery",
          "fallback",
          "disabled",
          "rejected",
          "saved",
          "native_default",
        ].find((source) => source === runtime?.programSource) ?? null,
      advertisedPrograms: Array.isArray(runtime?.advertisedCyberAccessPrograms)
        ? runtime.advertisedCyberAccessPrograms.map(cyberProgramLabel)
        : null,
      observed: measured.observedRuntime ?? null,
    },
  };
}
type Sample = ReturnType<typeof project>;

function distribution(values: (number | null | undefined)[]) {
  const samples = values
    .filter((v): v is number => v != null && Number.isFinite(v) && v >= 0)
    .sort((a, b) => a - b);
  const percentile = (fraction: number) =>
    samples[Math.ceil(samples.length * fraction) - 1] ?? null;
  return {
    samples: samples.length,
    p50: percentile(0.5),
    p95: percentile(0.95),
  };
}

function aggregate(rows: Sample[]) {
  const outcomes = { running: 0, completed: 0, failed: 0, canceled: 0 };
  const usageCoverage = { complete: 0, partial: 0, unavailable: 0 };
  const severityCounts = emptySeverityCounts();
  const features = {
    patch: 0,
    validate: 0,
    createPr: 0,
    knowledgeBase: 0,
    rubric: 0,
    postScanPrompt: 0,
    scanPrompt: 0,
    validationPrompt: 0,
    ownerSuggestions: 0,
    headless: 0,
    profile: 0,
    workflow: 0,
  };
  const cliOverrides = {
    samples: 0,
    counts: Object.fromEntries(Object.keys(sourceKeys).map((key) => [key, 0])),
  };
  const trustedAccess = { granted: 0, not_granted: 0, unknown: 0 };
  const nativeFailures = {
    policy_refusal: 0,
    forbidden: 0,
    unauthorized: 0,
    rate_limited: 0,
    timeout: 0,
    network_error: 0,
    unknown: 0,
  };
  const stopReasons = {
    saturated: 0,
    capped: 0,
    run_limit: 0,
    time_limit: 0,
    cost_limit: 0,
    token_limit: 0,
  };
  const tokensByRole = { samples: 0, parent: 0, workers: 0 };
  let configuredScans = 0,
    findings = 0,
    countedScans = 0,
    withHighOrCritical = 0,
    severitySamples = 0;
  let thresholdSamples = 0,
    thresholdMet = 0,
    budgetStops = 0,
    withDeferredReview = 0,
    resumedScans = 0;
  let deferredSamples = 0;
  let limitationSamples = 0;
  let withLimitations = 0;
  let tokens: ScanTokenUsage | null = null;
  let pricedScans = 0,
    incompletePrices = 0,
    missingUpper = 0,
    lower = 0n,
    upper = 0n;
  for (const {
    lifecycle,
    measured,
    cost,
    attempts,
    roleTokens,
    config,
  } of rows) {
    outcomes[lifecycle.status]++;
    const advisory =
      attempts.findLast((a) => a.trustedAccessStatus)?.trustedAccessStatus ??
      "unknown";
    if (Object.hasOwn(trustedAccess, advisory)) trustedAccess[advisory]++;
    for (const attempt of attempts)
      if (
        attempt.nativeFailure &&
        Object.hasOwn(nativeFailures, attempt.nativeFailure)
      )
        nativeFailures[attempt.nativeFailure]++;
    if (lifecycle.stopReason) stopReasons[lifecycle.stopReason]++;
    if (config) {
      configuredScans++;
      if (config.sources) {
        cliOverrides.samples++;
        for (const key of Object.keys(sourceKeys))
          if (config.sources[key] === "cli") cliOverrides.counts[key]!++;
      }
      for (const k of Object.keys(features) as (keyof typeof features)[])
        if (config.features?.[k] === true) features[k]++;
    }
    if (attempts.some((a) => a.resumed)) resumedScans++;
    if (
      attempts.some((a) => a.budgetStop) ||
      lifecycle.stopReason === "cost_limit" ||
      lifecycle.stopReason === "token_limit"
    )
      budgetStops++;
    if (lifecycle.status === "completed") {
      if (lifecycle.deferredCount != null) deferredSamples++;
      if (lifecycle.limitationCount != null) limitationSamples++;
      if ((lifecycle.limitationCount ?? 0) > 0) withLimitations++;
      if ((lifecycle.deferredCount ?? 0) > 0) withDeferredReview++;
      if (lifecycle.findingCount != null) {
        countedScans++;
        findings += lifecycle.findingCount;
      }
      const counts = lifecycle.severityCounts;
      if (counts) {
        severitySamples++;
        for (const severity of SCAN_SEVERITIES)
          severityCounts[severity] += counts[severity];
        if (counts.high + counts.critical > 0) withHighOrCritical++;
      }
      const met = attempts.at(-1)?.severityThresholdMet;
      if (met !== undefined) {
        thresholdSamples++;
        if (met) thresholdMet++;
      }
    }
    usageCoverage[
      measured.complete
        ? "complete"
        : measured.usage
          ? "partial"
          : "unavailable"
    ]++;
    if (measured.usage) tokens = addTokenUsage(tokens, measured.usage);
    if (roleTokens) {
      tokensByRole.samples++;
      tokensByRole.parent += roleTokens.parent;
      tokensByRole.workers += roleTokens.workers;
    }
    if (cost && Number.isFinite(cost.estimatedUsd) && cost.estimatedUsd >= 0) {
      pricedScans++;
      if (
        !measured.complete ||
        measured.warnings?.includes("cost_estimate_covers_earlier_usage")
      )
        incompletePrices++;
      lower += usdUnits(cost.estimatedUsd);
      const max = cost.estimatedUsdRange?.max;
      if (max != null && Number.isFinite(max) && max >= cost.estimatedUsd)
        upper += usdUnits(max);
      else missingUpper++;
    }
  }
  const completed = rows.filter((r) => r.lifecycle.status === "completed");
  return {
    scans: rows.length,
    outcomes,
    configuredScans,
    features,
    cliOverrides,
    resumedScans,
    budgetStops,
    limitationSamples,
    withLimitations,
    deferredSamples,
    withDeferredReview,
    trustedAccess,
    nativeFailures,
    stopReasons,
    findings: {
      samples: countedScans,
      total: countedScans ? findings : null,
      severitySamples,
      severityCounts: severitySamples ? severityCounts : null,
      withHighOrCritical,
      thresholdSamples,
      thresholdMet,
    },
    completedElapsedMs: distribution(
      completed.map((r) => r.lifecycle.elapsedMs),
    ),
    firstReportableMs: distribution(
      completed.map((r) => r.lifecycle.firstReportableMs),
    ),
    phaseStartedMs: Object.fromEntries(
      scanPhaseSchema.options
        .map(
          (phase) =>
            [
              phase,
              distribution(
                completed.map((r) => r.lifecycle.phaseStartedMs?.[phase]),
              ),
            ] as const,
        )
        .filter(([, value]) => value.samples > 0),
    ),
    registrationMs: distribution(
      rows.map((r) => r.attempts.find((a) => !a.resumed)?.registrationMs),
    ),
    usageCoverage,
    observedTokens:
      tokens && Number.isSafeInteger(tokens.total_tokens) ? tokens : null,
    tokensByRole:
      tokensByRole.samples &&
      Number.isSafeInteger(tokensByRole.parent + tokensByRole.workers)
        ? tokensByRole
        : null,
    observedCostUsd: {
      pricedScans,
      incompletePrices,
      unpricedScans: rows.length - pricedScans,
      missingUpper,
      min: pricedScans ? unitsToUsd(lower) : null,
      max: pricedScans && !missingUpper ? unitsToUsd(upper) : null,
    },
  };
}

/** Summarize registered scans without including target data or correlation IDs.
 * Provide snapshots in observation order. Attempts supply settings and execution evidence.
 * Token and cost samples always come from a single reconciled snapshot per scan.
 */
export function summarizeScanAnalytics(
  scans: readonly ScanAnalyticsSnapshot[],
  events: readonly OperationTelemetryEvent[] = [],
) {
  const latest = new Map(scans.map((s) => [s.lifecycle.scanId, s]));
  const attempts = new Map<string, OperationTelemetryEvent[]>();
  const seen = new Set<string>();
  for (const event of events) {
    if (
      event.type !== "attempt_finished" ||
      event.command !== "scan" ||
      event.reusedResult ||
      !event.scanId ||
      !latest.has(event.scanId) ||
      seen.has(event.eventId)
    )
      continue;
    seen.add(event.eventId);
    const group = attempts.get(event.scanId) ?? [];
    group.push(event);
    attempts.set(event.scanId, group);
  }
  const samples: Sample[] = [];
  const cohorts = new Map<string, Sample[]>();
  let imports = 0,
    mocks = 0,
    unknownMock = 0;
  for (const [id, scan] of latest) {
    if (scan.lifecycle.mode === "import") {
      imports++;
      continue;
    }
    if (scan.lifecycle.mock === true) {
      mocks++;
      continue;
    }
    if (scan.lifecycle.mock == null) unknownMock++;
    const sample = project(scan, attempts.get(id) ?? []);
    samples.push(sample);
    const key = JSON.stringify(sample.dimensions);
    const group = cohorts.get(key) ?? [];
    group.push(sample);
    cohorts.set(key, group);
  }
  return {
    schemaVersion: 1 as const,
    excluded: { imports, mocks, duplicates: scans.length - latest.size },
    unknownMock,
    totals: aggregate(samples),
    cohorts: Array.from(cohorts.values(), (group) => ({
      dimensions: group[0]!.dimensions,
      ...aggregate(group),
    })),
  };
}
