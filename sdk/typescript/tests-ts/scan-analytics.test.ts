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
