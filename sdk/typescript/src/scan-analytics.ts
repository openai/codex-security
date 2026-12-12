import type { ScanLifecycle } from "./api.js";
import { addTokenUsage, savedScanMeasurement } from "./cost.js";
import {
  publicModelLabel,
  type ScanCost,
  type ScanTokenUsage,
} from "./cost-model.js";
import { pricingWarning } from "./observed-runtime.js";
import {
  collectAttempts,
  distribution,
  emptySeverityCounts,
  summarizeScanOutcomes,
  type OperationTelemetryEvent,
} from "./operation-telemetry.js";
import { asRecord } from "./record.js";
import {
  cyberProgramLabel,
  effortLabel,
  member,
  providerFamily,
  serviceTiers,
} from "./runtime-labels.js";
import {
  featureKeys,
  numericLimits,
  origins,
  programSources,
  sourceKeys,
} from "./scan-configuration-telemetry.js";
import {
  COST_LIMIT_BASES,
  SCAN_SEVERITIES,
  SCAN_STOP_REASONS,
} from "./scan-settings.js";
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

// Build suffixes may identify private deployments.
function release(version: string | null) {
  return version?.match(/^(\d+\.\d+\.\d+)(?:[-+]|$)/u)?.[1] ?? null;
}

const authMethods = [
  "host",
  "command",
  "api_key",
  "stored_credentials",
  "aws_credentials",
] as const;
const routes = ["openai", "amazon-bedrock", "gcp", "unknown"] as const;
const targets = ["repository", "paths", "refs", "working_tree"] as const;

function project(
  scan: ScanAnalyticsSnapshot,
  attempts: OperationTelemetryEvent[],
) {
  const { lifecycle } = scan;
  // A resume may have changed the model or budget. Keep the original launch separate.
  attempts.sort(
    (a, b) =>
      String(a.occurredAt).localeCompare(String(b.occurredAt)) ||
      Number(a.resumed) - Number(b.resumed),
  );
  const launch = attempts.find((a) => !a.resumed);
  const config = launch?.scanConfiguration;
  const runtime = config?.runtime;
  const advertised = runtime?.advertisedCyberAccessPrograms;
  const saved = asRecord(scan.usage);
  const measured = savedScanMeasurement(saved ?? {});
  const model = runtime?.model ?? scan.model;
  const limits = config?.limits;
  const roles = asRecord(saved?.["byRole"]);
  const parentTokens = asRecord(roles?.["parent"])?.["totalTokens"];
  const workerTokens = asRecord(roles?.["workers"])?.["totalTokens"];
  return {
    lifecycle,
    attempts,
    measured,
    config,
    registrationMs: launch?.registrationMs,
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
      failureSeverity: member(SCAN_SEVERITIES, config?.failureSeverity) ?? null,
      command: member(origins, config?.origin) ?? null,
      integration:
        config?.integration === "github_action" ? "github_action" : null,
      target: member(targets, config?.target) ?? null,
      model: model ? publicModelLabel(model) : null,
      reasoningEffort:
        effortLabel(
          runtime?.reasoningEffort ?? scan.reasoningEffort ?? undefined,
        ) ?? null,
      provider:
        runtime?.providerFamily === undefined
          ? null
          : providerFamily(runtime.providerFamily),
      pricingRoute: member(routes, runtime?.pricingRoute) ?? null,
      limits: limits
        ? {
            ...numericLimits(limits, limits, null),
            costLimitBasis:
              limits.maxCostUsd == null
                ? null
                : (member(COST_LIMIT_BASES, limits.costLimitBasis) ??
                  "baseline"),
          }
        : null,
      auth: member(authMethods, runtime?.authMethod) ?? null,
      daybreak:
        typeof runtime?.daybreak === "boolean" ? runtime.daybreak : null,
      apiKeyCyberAccessEnabled:
        typeof runtime?.apiKeyCyberAccessEnabled === "boolean"
          ? runtime.apiKeyCyberAccessEnabled
          : null,
      serviceTier: member(serviceTiers, runtime?.serviceTier) ?? null,
      requestedProgram: config?.requested?.cyberAccessProgram
        ? cyberProgramLabel(config.requested.cyberAccessProgram)
        : null,
      selectedProgram: runtime?.cyberAccessProgram
        ? cyberProgramLabel(runtime.cyberAccessProgram)
        : null,
      programSource: member(programSources, runtime?.programSource) ?? null,
      advertisedPrograms: Array.isArray(advertised)
        ? advertised.map(cyberProgramLabel)
        : null,
      observed: measured.observedRuntime ?? null,
    },
  };
}
type Sample = ReturnType<typeof project>;

function summarizeUsage(rows: Sample[]) {
  const usageCoverage = { complete: 0, partial: 0, unavailable: 0 };
  const tokensByRole = { samples: 0, parent: 0, workers: 0 };
  let tokens: ScanTokenUsage | null = null;
  let pricedScans = 0,
    incompletePrices = 0,
    missingUpper = 0,
    lower = 0n,
    upper = 0n;
  for (const { measured, cost, roleTokens } of rows) {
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
  return {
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

function summarizeCompleted(completed: Sample[]) {
  const severityCounts = emptySeverityCounts();
  const review = {
    deferredSamples: 0,
    withDeferredReview: 0,
    limitationSamples: 0,
    withLimitations: 0,
  };
  const findings = {
    samples: 0,
    severitySamples: 0,
    withHighOrCritical: 0,
    thresholdSamples: 0,
    thresholdMet: 0,
  };
  let total = 0;
  for (const { lifecycle, attempts } of completed) {
    const {
      findingCount,
      severityCounts: counts,
      deferredCount,
      limitationCount,
    } = lifecycle;
    if (deferredCount != null) review.deferredSamples++;
    if (deferredCount) review.withDeferredReview++;
    if (limitationCount != null) review.limitationSamples++;
    if (limitationCount) review.withLimitations++;
    if (findingCount != null) {
      findings.samples++;
      total += findingCount;
    }
    if (counts) {
      findings.severitySamples++;
      for (const severity of SCAN_SEVERITIES)
        severityCounts[severity] += counts[severity];
      if (counts.high || counts.critical) findings.withHighOrCritical++;
    }
    const met = attempts.at(-1)?.severityThresholdMet;
    if (typeof met === "boolean") findings.thresholdSamples++;
    if (met === true) findings.thresholdMet++;
  }
  const phaseStartedMs: Record<string, ReturnType<typeof distribution>> = {};
  for (const phase of scanPhaseSchema.options) {
    const times = distribution(
      completed.map((r) => r.lifecycle.phaseStartedMs?.[phase]),
    );
    if (times.samples) phaseStartedMs[phase] = times;
  }
  return {
    ...review,
    findings: {
      ...findings,
      total: findings.samples ? total : null,
      severityCounts: findings.severitySamples ? severityCounts : null,
    },
    completedElapsedMs: distribution(
      completed.map((r) => r.lifecycle.elapsedMs),
    ),
    firstReportableMs: distribution(
      completed.map((r) => r.lifecycle.firstReportableMs),
    ),
    phaseStartedMs,
  };
}

function zeroCounts<K extends string>(keys: readonly K[]) {
  return Object.fromEntries(keys.map((key) => [key, 0])) as Record<K, number>;
}

function aggregate(rows: Sample[]) {
  const outcomes = { running: 0, completed: 0, failed: 0, canceled: 0 };
  const stopReasons = zeroCounts(SCAN_STOP_REASONS);
  const features = zeroCounts(featureKeys);
  const tracked = Object.keys(sourceKeys);
  const cliOverrides = { samples: 0, counts: zeroCounts(tracked) };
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
  let configuredScans = 0,
    resumedScans = 0,
    budgetStops = 0;
  for (const { lifecycle, attempts, config } of rows) {
    outcomes[lifecycle.status]++;
    const advisory =
      attempts.findLast((a) => a.trustedAccessStatus)?.trustedAccessStatus ??
      "unknown";
    if (Object.hasOwn(trustedAccess, advisory)) trustedAccess[advisory]++;
    for (const { nativeFailure } of attempts)
      if (nativeFailure && Object.hasOwn(nativeFailures, nativeFailure))
        nativeFailures[nativeFailure]++;
    if (lifecycle.stopReason) stopReasons[lifecycle.stopReason]++;
    if (config) {
      configuredScans++;
      if (config.sources) {
        cliOverrides.samples++;
        for (const key of tracked)
          if (config.sources[key] === "cli") cliOverrides.counts[key]!++;
      }
      for (const k of featureKeys)
        if (config.features?.[k] === true) features[k]++;
    }
    if (attempts.some((a) => a.resumed)) resumedScans++;
    if (
      attempts.some((a) => a.budgetStop) ||
      lifecycle.stopReason === "cost_limit" ||
      lifecycle.stopReason === "token_limit"
    )
      budgetStops++;
  }
  const usage = summarizeUsage(rows);
  const { reports, policyRefusals } = summarizeScanOutcomes(rows);
  const cost = usage.observedCostUsd;
  const complete =
    reports.ready > 0 &&
    reports.unknown === 0 &&
    cost.incompletePrices === 0 &&
    cost.unpricedScans === 0;
  return {
    scans: rows.length,
    reports,
    policyRefusals,
    estimatedUsdPerReadyReport:
      complete && cost.min !== null
        ? {
            min: cost.min / reports.ready,
            max: cost.max === null ? null : cost.max / reports.ready,
          }
        : null,
    outcomes,
    configuredScans,
    features,
    cliOverrides,
    resumedScans,
    budgetStops,
    trustedAccess,
    nativeFailures,
    stopReasons,
    registrationMs: distribution(rows.map((r) => r.registrationMs)),
    ...summarizeCompleted(
      rows.filter((r) => r.lifecycle.status === "completed"),
    ),
    ...usage,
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
  const { attempts } = collectAttempts(
    events.filter(
      (event) =>
        event.command === "scan" &&
        !event.reusedResult &&
        (event.type === "attempt_started" ||
          (event.scanId && latest.has(event.scanId))),
    ),
  );
  const byScan = Map.groupBy(
    attempts.values().filter((event) => event.type === "attempt_finished"),
    (event) => event.scanId,
  );
  const samples: Sample[] = [];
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
    samples.push(project(scan, byScan.get(id) ?? []));
  }
  const cohorts = Map.groupBy(samples, (row) => JSON.stringify(row.dimensions));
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
