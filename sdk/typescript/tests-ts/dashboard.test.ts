import { expect, test } from "bun:test";
import { copyFile, mkdir } from "node:fs/promises";
import { basename, join } from "node:path";
import { main } from "../src/cli.js";
import type { JsonObject } from "../src/config.js";
import {
  DashboardService,
  normalizeDashboardFinding,
  normalizeDashboardFindingDetail,
  normalizeDashboardRepository,
  normalizeDashboardScan,
  normalizeDashboardUsage,
  startDashboardServer,
} from "../src/server/dashboard.js";
import { runWorkbench, workbenchEnvironment } from "../src/runtime.js";
import { dependencies } from "./cli-fixtures.js";
import { createCliTest } from "./support/cli-run.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const NOW = new Date("2026-12-12T12:00:00.000Z");

function scan(overrides: Record<string, unknown> = {}) {
  return {
    scanId: "scan-1",
    targetId: "target-1",
    targetPath: "C:\\work\\alpha",
    targetRevision: "abc123",
    scope: ".",
    mode: "deep",
    lifecycle: {
      status: "completed",
      startedAt: "2026-12-10T10:00:00.000Z",
      finishedAt: "2026-12-10T10:05:00.000Z",
    },
    progress: {
      phase: "reporting",
      candidates: { reportable: 2 },
      coverage: { closedRows: 4, filesTotal: 4 },
    },
    findingCount: 2,
    model: "ds41-local",
    reasoningEffort: "low",
    severityCounts: { high: 1, medium: 1 },
    usage: {
      coverage: "complete",
      source: "codex_rollout",
      inputTokens: 1000,
      cachedInputTokens: 800,
      outputTokens: 200,
      reasoningOutputTokens: 50,
      totalTokens: 1200,
      estimatedUsd: 0.01,
    },
    continuationThreadId: "thread-1",
    scanDir: "C:\\work\\alpha\\.state\\scans\\scan-1",
    failureMessage: null,
    warnings: [],
    ...overrides,
  };
}

const runningScan = scan({
  scanId: "scan-2",
  targetId: "target-2",
  targetPath: "/work/beta",
  lifecycle: { status: "running", startedAt: "2026-12-12T09:00:00.000Z" },
  progress: { phase: "reviewing_files", candidates: { reportable: 0 } },
  findingCount: 0,
  severityCounts: {},
  usage: { coverage: "unavailable", warnings: ["scan_thread_unavailable"] },
});

const failedScan = scan({
  scanId: "scan-3",
  targetId: "target-1",
  targetPath: "C:\\work\\alpha",
  lifecycle: {
    status: "failed",
    startedAt: "2026-12-11T08:00:00.000Z",
    finishedAt: "2026-12-11T08:01:00.000Z",
  },
  progress: { phase: "preparing" },
  findingCount: 0,
  severityCounts: {},
  usage: { coverage: "unavailable" },
  failureMessage: "Model request failed.",
});

const findingSummary = {
  findingId: "csf_1",
  occurrenceId: "occ_1",
  scanId: "scan-1",
  title: "SQL injection in user lookup",
  summary: "A query string reaches the database without parameters.",
  severity: { level: "high" },
  status: "open",
  locationPath: "src/users.ts",
  occurrenceCount: 2,
  confirmedInLatestScan: true,
  knownSince: "2026-12-10T10:01:00.000Z",
  createdAt: "2026-12-10T10:01:00.000Z",
  updatedAt: "2026-12-10T10:02:00.000Z",
  targetId: "target-1",
  targetPath: "C:\\work\\alpha",
  scope: ".",
};

const closedFindingSummary = {
  ...findingSummary,
  findingId: "csf_2",
  occurrenceId: "occ_2",
  title: "Weak random token",
  summary: "Session identifiers use Math.random.",
  severity: { level: "medium" },
  status: "closed",
  locationPath: "src/session.ts",
  occurrenceCount: 1,
  confirmedInLatestScan: false,
  createdAt: "2026-12-10T10:03:00.000Z",
};

const fullFinding = {
  findingId: "csf_1",
  occurrenceId: "occ_1",
  ruleId: "sql-injection.query",
  title: findingSummary.title,
  summary: findingSummary.summary,
  severity: { level: "high", score: 8.2, scoringSystem: "CVSS:3.1" },
  confidence: { level: "high", rationale: "Direct source trace." },
  taxonomy: { category: "sql-injection", cwe: ["CWE-89"] },
  locations: [
    { path: "src/users.ts", startLine: 12, endLine: 18, role: "sink" },
  ],
  remediation: "Use a parameterized query.",
  remediationTests: [
    "Assert that a quoted name does not change the query shape.",
  ],
  preventiveControls: ["Centralize database access in a typed repository."],
  provenance: { source: "local_plugin" },
  triage: { status: "open", note: "Reachable from the public route." },
  validation: { status: "validated" },
  attackPath: { steps: ["HTTP request", "SQL query"] },
  codeEvidence: [
    { path: "src/users.ts", startLine: 12, snippet: "db.query(sql)" },
  ],
  extensions: {},
};

function runner() {
  const calls: string[][] = [];
  const run = async (args: readonly string[]): Promise<JsonObject> => {
    calls.push([...args]);
    switch (args[0]) {
      case "list-scans":
        return {
          scans: [scan(), runningScan, failedScan],
          limit: 100,
          offset: 0,
          nextOffset: null,
          total: 3,
        };
      case "list-global-findings":
        return {
          findings: [findingSummary, closedFindingSummary],
          limit: 100,
          offset: 0,
          nextOffset: null,
        };
      case "list-repositories":
        return {
          repositories: [
            {
              targetId: "target-1",
              displayName: "alpha",
              targetPath: "C:\\work\\alpha",
              scanCount: 2,
              openFindingsCount: 1,
              checkoutAvailable: true,
              latestScan: scan(),
            },
            {
              targetId: "target-2",
              displayName: "beta",
              targetPath: "/work/beta",
              scanCount: 1,
              openFindingsCount: 0,
              checkoutAvailable: false,
              latestScan: runningScan,
            },
          ],
          limit: 100,
          offset: 0,
          nextOffset: null,
        };
      case "database-info":
        return { databasePath: "C:\\state\\workbench.sqlite3" };
      case "get-scan":
        return {
          scan: {
            ...scan(),
            artifacts: { findings: "C:\\state\\findings.json" },
            findings: [fullFinding],
            reportAvailable: true,
            threatModelAvailable: true,
            remediationAvailable: true,
            warnings: ["coverage_partial"],
            userContext: "Review the HTTP handlers.",
            targetSummary: "Express service with three routes.",
            coverage: { mode: "repository" },
          },
          recipe: { mode: "deep", model: "ds41-local" },
        };
      case "export-findings":
        return { export: { format: "json", path: "C:\\state\\findings.json" } };
      default:
        throw new Error(`Unexpected workbench command: ${args.join(" ")}`);
    }
  };
  return { run, calls };
}

const readExportFile = async () =>
  JSON.stringify({
    documentType: "codex-security.findings",
    findings: [fullFinding],
  });

test("normalizes Basalt usage and scan state", () => {
  const normalized = normalizeDashboardScan(scan());
  expect(normalized).toMatchObject({
    scanId: "scan-1",
    repositoryName: "alpha",
    status: "completed",
    phase: "reporting",
    durationSeconds: 300,
    model: "ds41-local",
    reasoningEffort: "low",
    findingCount: 2,
    progress: { reviewed: 4, total: 4, reportable: 2, deepPass: null },
  });
  expect(normalized.usage).toMatchObject({
    available: true,
    inputTokens: 1000,
    cachedInputTokens: 800,
    outputTokens: 200,
    reasoningOutputTokens: 50,
    totalTokens: 1200,
    estimatedUsd: 0.01,
    coverage: "complete",
    source: "codex_rollout",
  });
  expect(
    normalizeDashboardUsage({ input_tokens: 10, output_tokens: 5 }).totalTokens,
  ).toBe(15);
  expect(normalizeDashboardUsage({}).available).toBe(false);
});

test("normalizes findings, details, and repositories", () => {
  expect(normalizeDashboardFinding(findingSummary)).toMatchObject({
    repositoryName: "alpha",
    locationPath: "src/users.ts",
    severity: "high",
    status: "open",
  });
  const detail = normalizeDashboardFindingDetail(fullFinding);
  expect(detail).toMatchObject({
    ruleId: "sql-injection.query",
    severityScore: 8.2,
    confidence: { level: "high", rationale: "Direct source trace." },
    taxonomy: { category: "sql-injection", cwe: ["CWE-89"] },
    locations: [
      { path: "src/users.ts", startLine: 12, endLine: 18, role: "sink" },
    ],
    remediation: "Use a parameterized query.",
    provenance: "local_plugin",
    triageNote: "Reachable from the public route.",
  });
  expect(
    normalizeDashboardRepository({
      targetId: "t",
      displayName: "alpha",
      scanCount: 2,
      openFindingsCount: 1,
      checkoutAvailable: true,
      latestScan: scan(),
    }).latestScan?.status,
  ).toBe("completed");
});

test("builds snapshot totals, trends, and usage from workbench pages", async () => {
  const { run, calls } = runner();
  const service = new DashboardService({
    stateDirectory: "C:\\state",
    run,
    readExportFile,
    now: () => NOW,
  });
  const snapshot = await service.snapshot();
  expect(snapshot.totals).toMatchObject({
    scans: 3,
    running: 1,
    completed: 1,
    failed: 1,
    canceled: 0,
    findings: 2,
    openFindings: 1,
    repositories: 2,
    inputTokens: 1000,
    cachedInputTokens: 800,
    outputTokens: 200,
    reasoningOutputTokens: 50,
    totalTokens: 1200,
    estimatedUsd: 0.01,
    cacheHitRate: 0.8,
  });
  expect(snapshot.severityCounts).toEqual({ high: 1, medium: 1 });
  expect(snapshot.statusCounts).toEqual({
    completed: 1,
    running: 1,
    failed: 1,
  });
  expect(snapshot.recentScans.map((item) => item.scanId)).toEqual([
    "scan-2",
    "scan-3",
    "scan-1",
  ]);
  expect(snapshot.usageByScan.map((item) => item.scanId)).toEqual(["scan-1"]);
  const trend = snapshot.trend.find((point) => point.date === "2026-12-10");
  expect(trend).toMatchObject({ scans: 1, findings: 2, high: 1, medium: 1 });
  expect(snapshot.databasePath).toBe("C:\\state\\workbench.sqlite3");
  expect(calls.some((args) => args[0] === "list-scans")).toBe(true);
  // Cached snapshots avoid repeating workbench processes.
  const before = calls.length;
  await service.snapshot();
  expect(calls.length).toBe(before);
});

test("loads scan details, enriches finding details, and exports findings", async () => {
  const { run } = runner();
  const service = new DashboardService({
    stateDirectory: "C:\\state",
    run,
    readExportFile,
    now: () => NOW,
  });
  const detail = await service.scanDetail("scan-1");
  expect(detail?.scan.repositoryName).toBe("alpha");
  expect(detail?.findings[0]?.locationPath).toBe("src/users.ts");
  expect(detail?.warnings).toEqual(["coverage_partial"]);
  expect(detail?.recipe).toEqual({ mode: "deep", model: "ds41-local" });

  const finding = await service.findingDetail("occ_1");
  expect(finding?.finding).toMatchObject({
    repositoryName: "alpha",
    locationPath: "src/users.ts",
    remediation: "Use a parameterized query.",
    updatedAt: "2026-12-10T10:02:00.000Z",
    occurrenceCount: 2,
  });
  expect(finding?.scan?.scanId).toBe("scan-1");
  expect(await service.findingDetail("missing")).toBeNull();

  const exported = await service.exportScan("scan-1", "json");
  expect(exported.contentType).toContain("application/json");
  expect(JSON.parse(exported.body)).toMatchObject({
    documentType: "codex-security.findings",
  });
});

test("serves dashboard API routes and static assets", async () => {
  const { run } = runner();
  const server = await startDashboardServer({
    host: "127.0.0.1",
    port: 0,
    stateDirectory: "C:\\state",
    run,
    readExportFile,
    now: () => NOW,
  });
  try {
    const overview = await fetch(`${server.url}/api/overview`).then(
      (response) => response.json(),
    );
    expect(overview.totals.scans).toBe(3);
    expect(overview.findings[0].title).toBe("SQL injection in user lookup");

    const detail = await fetch(`${server.url}/api/scans/scan-1`).then(
      (response) => response.json(),
    );
    expect(detail.findings[0].remediation).toBe("Use a parameterized query.");

    const finding = await fetch(`${server.url}/api/findings/occ_1`).then(
      (response) => response.json(),
    );
    expect(finding.finding.repositoryName).toBe("alpha");

    const exported = await fetch(`${server.url}/api/export/scan-1?format=json`);
    expect(exported.headers.get("content-disposition")).toContain(
      "codex-security-scan-1.json",
    );
    expect((await exported.json()).documentType).toBe(
      "codex-security.findings",
    );

    const html = await fetch(`${server.url}/`);
    expect(html.headers.get("content-type")).toContain("text/html");
    expect(html.headers.get("content-security-policy")).toContain(
      "default-src 'self'",
    );
    expect(await html.text()).toContain("Codex Security");

    const script = await fetch(`${server.url}/app.js`);
    expect(script.headers.get("content-type")).toContain("text/javascript");
    expect(await script.text()).toContain("Security overview");

    const missing = await fetch(`${server.url}/api/missing`);
    expect(missing.status).toBe(404);
    expect(await missing.json()).toEqual({ error: "not_found" });
  } finally {
    await server.close();
  }
});

test("reads real workbench state imported from the example findings document", async () => {
  await using fixture = await scopedTemporaryDirectory("dashboard-");
  const stateDirectory = join(fixture.path, "state");
  await mkdir(stateDirectory, { recursive: true });
  const source = join(fixture.path, "findings.json");
  await copyFile(
    join(PLUGIN_ROOT, "examples", "legacy-completed-scan", "findings.json"),
    source,
  );
  const environment = {
    ...process.env,
    CODEX_SECURITY_STATE_DIR: stateDirectory,
  };
  const cli = createCliTest(main);
  const code = await cli.runCli(["scan", "import", source, "--json"], {
    ...dependencies({ environment }),
    runWorkbench: (args, input) =>
      runWorkbench(
        {
          pluginRoot: PLUGIN_ROOT,
          environment: workbenchEnvironment(environment),
          stateDirectory,
        },
        args,
        input,
      ),
  });
  expect(code, cli.stderr.text()).toBe(0);

  const server = await startDashboardServer({
    host: "127.0.0.1",
    port: 0,
    stateDirectory,
    environment,
  });
  try {
    const overview = await fetch(`${server.url}/api/overview`).then(
      (response) => response.json(),
    );
    expect(overview.totals.scans).toBe(1);
    expect(overview.totals.findings).toBe(1);
    expect(overview.findings[0]).toMatchObject({
      title: "Unsafe archive extraction can escape the output directory",
      severity: "high",
      status: "open",
      locationPath: "src/extract.py",
    });
    expect(overview.repositories[0].displayName).toBe(
      basename(overview.scans[0].targetPath),
    );
    expect(overview.scans[0].status).toBe("completed");

    const finding = await fetch(
      `${server.url}/api/findings/${encodeURIComponent(overview.findings[0].occurrenceId)}`,
    ).then((response) => response.json());
    expect(finding.finding.repositoryName).toBe(
      overview.repositories[0].displayName,
    );
    expect(finding.finding.locations[0]).toMatchObject({
      path: "src/extract.py",
      startLine: 41,
      endLine: 44,
    });
    expect(finding.finding.remediation).toContain("Normalize destinations");

    const exported = await fetch(
      `${server.url}/api/export/${overview.scans[0].scanId}?format=json`,
    ).then((response) => response.json());
    expect(exported.findings).toHaveLength(1);
    expect(exported.findings[0].title).toBe(overview.findings[0].title);
  } finally {
    await server.close();
  }
});
