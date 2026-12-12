import { expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { appendFile, readFile } from "node:fs/promises";
import { join } from "node:path";
import { main } from "../src/cli.js";
import { configurationSources } from "../src/project-config.js";
import {
  summarizeScanAnalytics,
  ScanResult,
  type ScanLifecycle,
} from "../src/index.js";
import {
  OperationTelemetry,
  emptySeverityCounts,
  readOperationTelemetry,
  summarizeOperationTelemetry,
  type OperationTelemetryEvent,
} from "../src/operation-telemetry.js";
import {
  scanConfigurationTelemetry,
  scanLaunch,
} from "../src/scan-configuration-telemetry.js";
import { dependencies } from "./cli-fixtures.js";
import { captureCli } from "./support/cli-run.js";
import { workflowFixture } from "./support/workflow-fixture.js";

function lifecycle(fields: Partial<ScanLifecycle> = {}): ScanLifecycle {
  return {
    scanId: randomUUID(),
    surface: "cli",
    mode: "standard",
    status: "completed",
    startedAt: "2026-01-01T00:00:00Z",
    finishedAt: "2026-01-01T00:00:01Z",
    hasReportableFindings: false,
    packageVersion: null,
    pluginVersion: null,
    mock: false,
    ...fields,
  };
}

test("measures the first report across resumes, including failures in its cost", () => {
  const clean = lifecycle({ findingCount: 0 });
  const failed = lifecycle({ status: "failed" });
  function attempt(
    scan: ScanLifecycle,
    offset: number,
  ): OperationTelemetryEvent {
    const time = new Date(Date.parse(clean.startedAt) + offset).toISOString();
    return {
      type: "attempt_finished",
      schemaVersion: 1,
      eventId: randomUUID(),
      operationId: scan.scanId,
      attemptId: randomUUID(),
      scanId: scan.scanId,
      command: "scan",
      surface: "sdk",
      packageVersion: "1.0.0",
      resumed: false,
      reusedResult: false,
      usageScopeId: scan.scanId,
      observedAt: time,
      occurredAt: time,
      attemptStartedAt: time,
      outcome: "failed",
      reportReadyMs: null,
      collection: { persisted: 1, writeFailures: 0 },
    };
  }
  const initial = { ...attempt(clean, 0), policyRefusalObserved: true };
  const resumed: OperationTelemetryEvent = {
    ...attempt(clean, 100),
    resumed: true,
    outcome: "completed",
    artifactComplete: true,
    reportReadyMs: 30,
    findingCount: 0,
    policyRefusalObserved: false,
  };
  const events = [
    resumed,
    initial,
    resumed,
    attempt(failed, 0),
    { ...attempt(clean, 200), reusedResult: true },
  ];
  const usage = {
    inputTokens: 3,
    cachedInputTokens: 1,
    cacheWriteInputTokens: 0,
    outputTokens: 1,
    reasoningOutputTokens: 0,
    totalTokens: 4,
    coverage: "complete",
  };
  const scans = [clean, failed].map((lifecycle) => ({
    lifecycle,
    usage,
    cost: { estimatedUsd: 1 },
  }));
  const expected = {
    reports: {
      ready: 1,
      readyRate: 0.5,
      notReturned: 1,
      unknown: 0,
      elapsedMs: { samples: 1, p50: 130, p95: 130 },
    },
    policyRefusals: {
      observed: 1,
      withReport: 1,
      withoutReport: 0,
      unknown: 1,
      noneObserved: 0,
    },
  };
  expect(summarizeOperationTelemetry(events).scans).toEqual(expected);
  expect(summarizeScanAnalytics(scans, events).totals).toMatchObject({
    ...expected,
    estimatedUsdPerReadyReport: { min: 2, max: null },
  });
  // Older terminals omit the start time, but the original launch can still
  // be timed when both receipts are present, in either replay order.
  const oldTerminal = {
    ...attempt(clean, 50),
    attemptStartedAt: undefined,
    reportReadyMs: undefined,
  };
  const start: OperationTelemetryEvent = {
    ...oldTerminal,
    type: "attempt_started",
    eventId: randomUUID(),
    occurredAt: initial.occurredAt,
    scanId: undefined,
    outcome: undefined,
    reusedResult: undefined,
  };
  const replay = [start, oldTerminal, resumed];
  for (const receipts of [replay, replay.toReversed()]) {
    expect(
      summarizeOperationTelemetry(receipts).scans.reports.elapsedMs,
    ).toEqual(expected.reports.elapsedMs);
    expect(
      summarizeScanAnalytics(scans, receipts).totals.reports.elapsedMs,
    ).toEqual(expected.reports.elapsedMs);
  }
  expect(
    summarizeOperationTelemetry([oldTerminal, resumed]).scans.reports.elapsedMs
      .samples,
  ).toBe(0);
  expect(summarizeScanAnalytics(scans, [resumed]).totals).toMatchObject({
    reports: {
      ready: 1,
      unknown: 1,
      readyRate: null,
      elapsedMs: { samples: 0 },
    },
    estimatedUsdPerReadyReport: null,
  });
  const legacy = { ...resumed, reportReadyMs: undefined };
  expect(summarizeOperationTelemetry([legacy]).scans.reports.unknown).toBe(1);
  expect(summarizeOperationTelemetry([initial]).scans).toMatchObject({
    reports: { readyRate: 0 },
    policyRefusals: { observed: 1, withReport: 0, withoutReport: 1 },
  });
  // Opposite snapshot/receipt disagreements must not cancel across scans.
  const stale = [
    { ...scans[0]!, lifecycle: { ...clean, status: failed.status } },
    { ...scans[1]!, lifecycle: { ...failed, status: clean.status } },
  ];
  expect(summarizeScanAnalytics(stale, events).totals).toMatchObject({
    reports: { ready: 0, unknown: 2, readyRate: null },
    estimatedUsdPerReadyReport: null,
  });
});

test("counts only eligible scan snapshots, preserving zeroes, partial costs and unknowns", () => {
  const failed = lifecycle({ status: "failed" });
  const clean = lifecycle({
    findingCount: 0,
    severityCounts: emptySeverityCounts(),
    elapsedMs: 30,
  });
  const limited = lifecycle({
    mode: "deep",
    findingCount: 2,
    severityCounts: { ...emptySeverityCounts(), high: 2 },
    elapsedMs: 50,
    firstReportableMs: 40,
    phaseStartedMs: { discovery: 10 },
    stopReason: "cost_limit",
    pluginVersion: "0.13.0-private-build",
    limitationCount: 1,
    deferredCount: 3,
    hasReportableFindings: true,
  });
  const usage = {
    inputTokens: 10,
    cachedInputTokens: 4,
    cacheWriteInputTokens: 0,
    outputTokens: 3,
    reasoningOutputTokens: 2,
    totalTokens: 13,
    coverage: "partial",
    byRole: { parent: { totalTokens: 6 }, workers: { totalTokens: 7 } },
  };
  const report = summarizeScanAnalytics([
    { lifecycle: lifecycle({ mock: true }) },
    { lifecycle: lifecycle({ mode: "import" }) },
    { lifecycle: lifecycle({ mock: null }) },
    { lifecycle: failed, usage, cost: { estimatedUsd: 0.1 } },
    { lifecycle: clean },
    { lifecycle: { ...limited, status: "running" }, usage },
    {
      lifecycle: limited,
      usage: { ...usage, coverage: "complete" },
      cost: {
        estimatedUsd: 0.2,
        estimatedUsdRange: { min: 0.2, max: 0.4, context: "unknown" },
      },
    },
  ]);
  expect(JSON.stringify(report)).not.toContain("private-build");
  expect(report).toMatchObject({
    unknownMock: 1,
    excluded: { imports: 1, mocks: 1, duplicates: 1 },
    totals: {
      scans: 4,
      outcomes: { completed: 3, failed: 1 },
      budgetStops: 1,
      limitationSamples: 1,
      withLimitations: 1,
      deferredSamples: 1,
      withDeferredReview: 1,
      findings: {
        total: 2,
        samples: 2,
        severitySamples: 2,
        withHighOrCritical: 1,
        severityCounts: { high: 2, critical: 0 },
      },
      usageCoverage: { partial: 1, complete: 1, unavailable: 2 },
      observedTokens: {
        total_tokens: 26,
        reasoning_output_tokens: 4,
        cache_write_input_tokens_reported: false,
      },
      tokensByRole: { samples: 2, parent: 12, workers: 14 },
      observedCostUsd: {
        min: 0.3,
        max: null,
        pricedScans: 2,
        incompletePrices: 1,
        unpricedScans: 2,
        missingUpper: 1,
      },
      completedElapsedMs: { samples: 2, p50: 30, p95: 50 },
      firstReportableMs: { samples: 1, p50: 40 },
      phaseStartedMs: { discovery: { samples: 1, p50: 10 } },
    },
  });
  expect(
    report.cohorts.find((g) => g.dimensions.mode === "deep")?.observedCostUsd
      .max,
  ).toBe(0.4);
  expect(summarizeScanAnalytics([]).totals).toMatchObject({
    findings: { total: null, severityCounts: null },
    observedTokens: null,
    observedCostUsd: { min: null, max: null },
    completedElapsedMs: { samples: 0, p95: null },
  });
});

test("CLI analytics joins registered attempts without exposing paths or charging resumed and cached work twice", async () => {
  await using fixture = await workflowFixture();
  const directory = fixture.environment.CODEX_SECURITY_STATE_DIR;
  const scan = lifecycle({
    findingCount: 1,
    hasReportableFindings: true,
    severityCounts: { ...emptySeverityCounts(), high: 1 },
  });
  const options = { command: "scan", surface: "cli", directory } as const;
  const first = new OperationTelemetry(options);
  first.configure(
    scanConfigurationTelemetry(
      {
        [scanLaunch]: {
          origin: "scan",
          patch: true,
          sources: configurationSources({ "scan.cyber_access_program": "cli" }),
        },
        cyberAccessProgram: "daybreak_blue",
      },
      {},
      {
        config: { model_provider: "private-route" },
        authentication: { method: "command", verified: false },
      },
    ),
  );
  await first.start();
  await first.bindOperation(scan.scanId);
  first.trustedAccessStatus = "unknown";
  first.policyRefusalObserved = true;
  await first.finish("failed");
  const resume = new OperationTelemetry({
    ...options,
    resumeScanId: scan.scanId,
  });
  await resume.start();
  await resume.bindOperation(scan.scanId);
  resume.configure(scanConfigurationTelemetry({ failureSeverity: "high" }));
  const result = new ScanResult({
    scanDir: fixture.scanDir,
    threadId: "private-thread",
    turnResult: {},
    mode: "repository",
    review: { excludedPaths: [] },
    manifest: JSON.parse(
      await readFile(join(fixture.scanDir, "scan-manifest.json"), "utf8"),
    ),
    findings: fixture.document,
  });
  result.findings.findings[0]!.severity.level = "high";
  const outcome = resume.scanOutcome(result);
  expect(outcome).toMatchObject({
    artifactComplete: true,
    severityThresholdMet: true,
    severityCounts: { high: 1 },
  });
  resume.trustedAccessStatus = "granted";
  resume.markReportReady();
  await resume.finish("completed", outcome);
  result.manifest.scan.status = "interrupted";
  expect(resume.scanOutcome(result)).toEqual({ artifactComplete: false });
  const { events } = await readOperationTelemetry(directory);
  const last = events.find((e) => e.resumed && e.type === "attempt_finished")!;
  expect(last).toMatchObject({
    scanId: scan.scanId,
    operationId: first.operationId,
    severityThresholdMet: true,
  });
  await appendFile(
    join(directory, "telemetry", resume.attemptId + ".jsonl"),
    [
      last,
      // Revised terminal receipts still represent a single attempt.
      { ...last, eventId: randomUUID(), nativeFailure: "timeout" },
      { ...last, eventId: randomUUID(), nativeFailure: "timeout" },
      {
        ...last,
        eventId: randomUUID(),
        reusedResult: true,
        severityThresholdMet: false,
      },
    ]
      .map((e) => JSON.stringify(e))
      .join("\n") + "\n{",
  );
  const output = captureCli(main, "stdout");
  const status = await output.run(
    ["scans", "list", "--analytics", "--json"],
    dependencies({
      environment: fixture.environment,
      currentDirectory: fixture.repository,
      onWorkbench: (args) => {
        expect(args).toContain("--analytics");
        return {
          scans: [
            {
              lifecycle: scan,
              model: "private-model",
              targetPath: fixture.repository,
              reasoningEffort: "private-effort",
              cost: { estimatedUsd: 1 },
              usage: {
                observedRuntime: {
                  parent: {
                    models: ["private-model"],
                    providers: ["private-route"],
                  },
                },
              },
            },
          ],
          findingHistory: { occurrences: 1 },
        };
      },
    }),
  );
  expect(status).toBe(0);
  const report = JSON.parse(output.text());
  expect(report).toMatchObject({
    journalParseFailures: 1,
    findingHistory: { occurrences: 1 },
    totals: {
      configuredScans: 1,
      cliOverrides: { samples: 1, counts: { cyberAccessProgram: 1, model: 0 } },
      resumedScans: 1,
      reports: {
        ready: 1,
        notReturned: 0,
        unknown: 0,
        elapsedMs: { samples: 1 },
      },
      policyRefusals: { observed: 1, withReport: 1 },
      estimatedUsdPerReadyReport: null,
      nativeFailures: { timeout: 1 },
      features: { patch: 1 },
      registrationMs: { samples: 1 },
      trustedAccess: { granted: 1 },
      observedCostUsd: { min: 1 },
      findings: { thresholdSamples: 1, thresholdMet: 1 },
    },
  });
  expect(report.cohorts[0].dimensions).toMatchObject({
    command: "scan",
    requestedProgram: "daybreak_blue",
    model: "custom",
    provider: "custom",
    reasoningEffort: "custom",
  });
  for (const raw of [
    "private-",
    scan.scanId,
    fixture.repository,
    first.operationId,
    result.findings.findings[0]!.title,
  ])
    expect(output.text()).not.toContain(raw);
});
