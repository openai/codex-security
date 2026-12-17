import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  bundledPluginRoot,
  codexSecurityStateDirectory,
  runWorkbench,
  workbenchEnvironment,
} from "../runtime.js";
import {
  BASALT_CONTEXT_WINDOW,
  BASALT_DEFAULT_MODEL,
  type JsonObject,
  type JsonValue,
} from "../config.js";
import { isRecord } from "../record.js";

export type ScanStatus =
  "running" | "completed" | "failed" | "canceled" | "unknown";

export interface DashboardUsage {
  available: boolean;
  inputTokens: number;
  cachedInputTokens: number;
  cacheWriteInputTokens: number;
  outputTokens: number;
  reasoningOutputTokens: number;
  totalTokens: number;
  estimatedUsd: number | null;
  coverage: string;
  source: string | null;
  warnings: string[];
}

export interface DashboardScan {
  scanId: string;
  targetId: string | null;
  targetPath: string;
  repositoryName: string;
  revision: string | null;
  scope: string;
  mode: string;
  status: ScanStatus;
  rawStatus: string;
  phase: string;
  startedAt: string | null;
  completedAt: string | null;
  updatedAt: string | null;
  durationSeconds: number | null;
  model: string | null;
  reasoningEffort: string | null;
  findingCount: number;
  severityCounts: Record<string, number>;
  progress: {
    reviewed: number | null;
    total: number | null;
    reportable: number | null;
    deepPass: number | null;
  };
  usage: DashboardUsage;
  error: string | null;
  threadId: string | null;
  scanDir: string | null;
}

export interface DashboardFinding {
  findingId: string;
  occurrenceId: string;
  scanId: string;
  title: string;
  summary: string;
  severity: string;
  status: string;
  locationPath: string | null;
  occurrenceCount: number;
  confirmedInLatestScan: boolean;
  knownSince: string | null;
  createdAt: string | null;
  updatedAt: string | null;
  targetId: string | null;
  targetPath: string | null;
  repositoryName: string;
  scope: string | null;
}

export interface DashboardFindingDetail extends DashboardFinding {
  ruleId: string | null;
  confidence: { level: string | null; rationale: string | null };
  taxonomy: { category: string | null; cwe: string[] };
  severityScore: number | null;
  severityRationale: string | null;
  severityVector: string | null;
  locations: {
    path: string;
    startLine: number | null;
    endLine: number | null;
    role: string | null;
  }[];
  remediation: string | null;
  remediationTests: string[];
  preventiveControls: string[];
  provenance: string | null;
  triageNote: string | null;
  closeReason: string | null;
  validation: JsonValue | null;
  attackPath: JsonValue | null;
  codeEvidence: JsonValue[];
  extensions: JsonObject | null;
}

export interface DashboardRepository {
  targetId: string;
  displayName: string;
  targetPath: string | null;
  scanCount: number;
  openFindingsCount: number;
  checkoutAvailable: boolean;
  latestScan: DashboardScan | null;
}

export interface DashboardTrendPoint {
  date: string;
  scans: number;
  findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
}

export interface DashboardSnapshot {
  generatedAt: string;
  stateDirectory: string;
  databasePath: string | null;
  scans: DashboardScan[];
  findings: DashboardFinding[];
  repositories: DashboardRepository[];
  totals: {
    scans: number;
    running: number;
    completed: number;
    failed: number;
    canceled: number;
    findings: number;
    openFindings: number;
    repositories: number;
    inputTokens: number;
    cachedInputTokens: number;
    outputTokens: number;
    reasoningOutputTokens: number;
    totalTokens: number;
    estimatedUsd: number | null;
    cacheHitRate: number | null;
  };
  severityCounts: Record<string, number>;
  statusCounts: Record<string, number>;
  phaseCounts: Record<string, number>;
  modelCounts: Record<string, number>;
  trend: DashboardTrendPoint[];
  recentScans: DashboardScan[];
  latestFindings: DashboardFinding[];
  usageByScan: {
    scanId: string;
    repositoryName: string;
    startedAt: string | null;
    model: string | null;
    usage: DashboardUsage;
  }[];
}

export interface DashboardScanDetail {
  scan: DashboardScan;
  findings: DashboardFindingDetail[];
  recipe: JsonObject | null;
  artifacts: JsonObject | null;
  warnings: string[];
  failureMessage: string | null;
  reportAvailable: boolean;
  threatModelAvailable: boolean;
  remediationAvailable: boolean;
  userContext: string | null;
  targetSummary: string | null;
  coverage: JsonObject | null;
}

export interface DashboardFindingDetailResponse {
  finding: DashboardFindingDetail;
  scan: DashboardScan | null;
}

export interface DashboardServiceOptions {
  stateDirectory?: string;
  environment?: NodeJS.ProcessEnv;
  run?: (args: readonly string[], input?: string) => Promise<JsonObject>;
  readExportFile?: (path: string) => Promise<string>;
  now?: () => Date;
}

const SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
  "informational",
] as const;

function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

function count(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

function record(value: unknown): JsonObject | null {
  return isRecord(value) ? (value as JsonObject) : null;
}

function jsonObjects(value: unknown): JsonObject[] {
  return Array.isArray(value)
    ? value.filter(isRecord).map((item) => item as JsonObject)
    : [];
}

function repositoryName(targetPath: string): string {
  const parts = targetPath.split(/[\\/]/u).filter(Boolean);
  return parts.at(-1) ?? targetPath;
}

function normalizedStatus(raw: JsonObject): {
  status: ScanStatus;
  rawStatus: string;
} {
  const lifecycle = record(raw["lifecycle"]);
  const progress = record(raw["progress"]);
  const rawStatus = String(
    lifecycle?.["status"] ?? progress?.["status"] ?? "unknown",
  ).toLowerCase();
  if (rawStatus === "complete" || rawStatus === "completed")
    return { status: "completed", rawStatus };
  if (rawStatus === "running" || rawStatus === "in_progress")
    return { status: "running", rawStatus };
  if (rawStatus === "failed" || rawStatus === "error")
    return { status: "failed", rawStatus };
  if (rawStatus === "canceled" || rawStatus === "cancelled")
    return { status: "canceled", rawStatus };
  return { status: "unknown", rawStatus };
}

function timestampMs(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

export function normalizeDashboardUsage(raw: unknown): DashboardUsage {
  const source = record(raw) ?? {};
  const nested = record(source["totals"]) ?? record(source["usage"]) ?? source;
  const pick = (...keys: string[]): number => {
    for (const key of keys) {
      if (typeof nested[key] === "number" && Number.isFinite(nested[key]))
        return nested[key] as number;
    }
    return 0;
  };
  const inputTokens = pick("inputTokens", "input_tokens");
  const cachedInputTokens = pick(
    "cachedInputTokens",
    "cached_input_tokens",
    "cacheReadInputTokens",
    "cache_read_input_tokens",
  );
  const cacheWriteInputTokens = pick(
    "cacheWriteInputTokens",
    "cache_write_input_tokens",
  );
  const outputTokens = pick("outputTokens", "output_tokens");
  const reasoningOutputTokens = pick(
    "reasoningOutputTokens",
    "reasoning_output_tokens",
  );
  const totalTokens =
    pick("totalTokens", "total_tokens") || inputTokens + outputTokens;
  const costCandidates = [
    nested["estimatedUsd"],
    nested["costUsd"],
    nested["totalCostUsd"],
    record(nested["cost"])?.["estimatedUsd"],
    record(source["cost"])?.["estimatedUsd"],
  ];
  const estimatedUsd =
    costCandidates.find(
      (value): value is number =>
        typeof value === "number" && Number.isFinite(value),
    ) ?? null;
  const warnings = Array.isArray(source["warnings"])
    ? source["warnings"].filter(
        (item): item is string => typeof item === "string",
      )
    : [];
  return {
    available:
      inputTokens > 0 ||
      outputTokens > 0 ||
      totalTokens > 0 ||
      estimatedUsd !== null,
    inputTokens,
    cachedInputTokens,
    cacheWriteInputTokens,
    outputTokens,
    reasoningOutputTokens,
    totalTokens,
    estimatedUsd,
    coverage: text(source["coverage"]) ?? "unavailable",
    source: text(source["source"]),
    warnings,
  };
}

export function normalizeDashboardScan(raw: JsonObject): DashboardScan {
  const lifecycle = record(raw["lifecycle"]);
  const progress = record(raw["progress"]);
  const coverage = record(progress?.["coverage"]);
  const candidates = record(progress?.["candidates"]);
  const targetPath = text(raw["targetPath"]) ?? "";
  const startedAt = text(raw["startedAt"]) ?? text(lifecycle?.["startedAt"]);
  const completedAt =
    text(raw["completedAt"]) ?? text(lifecycle?.["finishedAt"]);
  const updatedAt = text(raw["updatedAt"]);
  const startMs = timestampMs(startedAt);
  const endMs = timestampMs(completedAt) ?? timestampMs(updatedAt);
  const { status, rawStatus } = normalizedStatus(raw);
  const severityCounts: Record<string, number> = {};
  const rawSeverity = record(raw["severityCounts"]);
  if (rawSeverity) {
    for (const [key, value] of Object.entries(rawSeverity))
      if (typeof value === "number") severityCounts[key] = value;
  }
  const reviewed =
    typeof progress?.["reviewed"] === "number"
      ? (progress["reviewed"] as number)
      : typeof progress?.["reviewItemsCompleted"] === "number"
        ? (progress["reviewItemsCompleted"] as number)
        : typeof coverage?.["closedRows"] === "number"
          ? (coverage["closedRows"] as number)
          : null;
  const total =
    typeof progress?.["total"] === "number"
      ? (progress["total"] as number)
      : typeof progress?.["reviewItemsTotal"] === "number"
        ? (progress["reviewItemsTotal"] as number)
        : typeof coverage?.["filesTotal"] === "number"
          ? (coverage["filesTotal"] as number)
          : null;
  const reportable =
    typeof candidates?.["reportable"] === "number"
      ? (candidates["reportable"] as number)
      : typeof progress?.["reportableFindingsCount"] === "number"
        ? (progress["reportableFindingsCount"] as number)
        : null;
  const findingCount = count(raw["findingCount"]) || reportable || 0;
  return {
    scanId: text(raw["scanId"]) ?? "",
    targetId: text(raw["targetId"]),
    targetPath,
    repositoryName: repositoryName(targetPath),
    revision: text(raw["targetRevision"]),
    scope: text(raw["scope"]) ?? ".",
    mode: text(raw["mode"]) ?? "standard",
    status,
    rawStatus,
    phase: text(progress?.["phase"]) ?? text(raw["phase"]) ?? "queued",
    startedAt,
    completedAt,
    updatedAt,
    durationSeconds:
      startMs !== null && endMs !== null && endMs >= startMs
        ? Math.round((endMs - startMs) / 1000)
        : null,
    model: text(raw["model"]),
    reasoningEffort: text(raw["reasoningEffort"]),
    findingCount,
    severityCounts,
    progress: {
      reviewed,
      total,
      reportable,
      deepPass:
        typeof progress?.["deepReviewPass"] === "number"
          ? (progress["deepReviewPass"] as number)
          : null,
    },
    usage: normalizeDashboardUsage(raw["usage"]),
    error: text(raw["failureMessage"]) ?? text(raw["error"]),
    threadId: text(raw["continuationThreadId"]),
    scanDir: text(raw["scanDir"]),
  };
}

export function normalizeDashboardFinding(raw: JsonObject): DashboardFinding {
  const severity = record(raw["severity"]);
  const targetPath = text(raw["targetPath"]);
  const firstLocation = jsonObjects(raw["locations"])[0];
  return {
    findingId: text(raw["findingId"]) ?? "",
    occurrenceId: text(raw["occurrenceId"]) ?? "",
    scanId: text(raw["scanId"]) ?? "",
    title: text(raw["title"]) ?? "Untitled finding",
    summary: text(raw["summary"]) ?? "",
    severity: text(severity?.["level"]) ?? "informational",
    status: text(raw["status"]) ?? "open",
    locationPath: text(raw["locationPath"]) ?? text(firstLocation?.["path"]),
    occurrenceCount: count(raw["occurrenceCount"]) || 1,
    confirmedInLatestScan: raw["confirmedInLatestScan"] === true,
    knownSince: text(raw["knownSince"]),
    createdAt: text(raw["createdAt"]),
    updatedAt: text(raw["updatedAt"]),
    targetId: text(raw["targetId"]),
    targetPath,
    repositoryName: targetPath
      ? repositoryName(targetPath)
      : "Unknown repository",
    scope: text(raw["scope"]),
  };
}

export function normalizeDashboardFindingDetail(
  raw: JsonObject,
): DashboardFindingDetail {
  const summary = normalizeDashboardFinding(raw);
  const severity = record(raw["severity"]);
  const confidence = record(raw["confidence"]);
  const taxonomy = record(raw["taxonomy"]);
  const locations = jsonObjects(raw["locations"]).map((location) => ({
    path: text(location["path"]) ?? "",
    startLine:
      typeof location["startLine"] === "number"
        ? (location["startLine"] as number)
        : null,
    endLine:
      typeof location["endLine"] === "number"
        ? (location["endLine"] as number)
        : null,
    role: text(location["role"]),
  }));
  const triage = record(raw["triage"]);
  const provenance = record(raw["provenance"]);
  const strings = (value: unknown): string[] =>
    Array.isArray(value)
      ? value.filter((item): item is string => typeof item === "string")
      : [];
  return {
    ...summary,
    ruleId: text(raw["ruleId"]),
    confidence: {
      level: text(confidence?.["level"]),
      rationale: text(confidence?.["rationale"]),
    },
    taxonomy: {
      category: text(taxonomy?.["category"]),
      cwe: strings(taxonomy?.["cwe"]),
    },
    severityScore:
      typeof severity?.["score"] === "number"
        ? (severity["score"] as number)
        : null,
    severityRationale: text(severity?.["rationale"]),
    severityVector: text(severity?.["vector"]),
    locations,
    remediation: text(raw["remediation"]),
    remediationTests: strings(raw["remediationTests"]),
    preventiveControls: strings(raw["preventiveControls"]),
    provenance: text(provenance?.["source"]),
    triageNote: text(triage?.["note"]),
    closeReason: text(triage?.["closeReason"]),
    validation: (raw["validation"] as JsonValue | undefined) ?? null,
    attackPath: (raw["attackPath"] as JsonValue | undefined) ?? null,
    codeEvidence: Array.isArray(raw["codeEvidence"])
      ? (raw["codeEvidence"] as JsonValue[])
      : [],
    extensions: record(raw["extensions"]),
  };
}

export function normalizeDashboardRepository(
  raw: JsonObject,
): DashboardRepository {
  const latest = record(raw["latestScan"]);
  return {
    targetId: text(raw["targetId"]) ?? "",
    displayName: text(raw["displayName"]) ?? "Unknown repository",
    targetPath: text(raw["targetPath"]),
    scanCount: count(raw["scanCount"]),
    openFindingsCount: count(raw["openFindingsCount"]),
    checkoutAvailable: raw["checkoutAvailable"] === true,
    latestScan: latest ? normalizeDashboardScan(latest) : null,
  };
}

function dayKey(date: Date): string {
  return date.toISOString().slice(0, 10);
}

function buildTrend(
  scans: DashboardScan[],
  findings: DashboardFinding[],
  now: Date,
): DashboardTrendPoint[] {
  const points = new Map<string, DashboardTrendPoint>();
  for (let offset = 13; offset >= 0; offset -= 1) {
    const date = new Date(
      Date.UTC(
        now.getUTCFullYear(),
        now.getUTCMonth(),
        now.getUTCDate() - offset,
      ),
    );
    const key = dayKey(date);
    points.set(key, {
      date: key,
      scans: 0,
      findings: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      informational: 0,
    });
  }
  for (const scan of scans) {
    const ms = timestampMs(scan.startedAt);
    if (ms === null) continue;
    const point = points.get(dayKey(new Date(ms)));
    if (point) point.scans += 1;
  }
  for (const finding of findings) {
    const ms = timestampMs(finding.createdAt ?? finding.knownSince);
    if (ms === null) continue;
    const point = points.get(dayKey(new Date(ms)));
    if (!point) continue;
    point.findings += 1;
    if (SEVERITIES.includes(finding.severity as (typeof SEVERITIES)[number]))
      point[finding.severity as (typeof SEVERITIES)[number]] += 1;
  }
  return [...points.values()];
}

function emptySnapshot(
  stateDirectory: string,
  databasePath: string | null,
  generatedAt: string,
  now: Date,
): DashboardSnapshot {
  return {
    generatedAt,
    stateDirectory,
    databasePath,
    scans: [],
    findings: [],
    repositories: [],
    totals: {
      scans: 0,
      running: 0,
      completed: 0,
      failed: 0,
      canceled: 0,
      findings: 0,
      openFindings: 0,
      repositories: 0,
      inputTokens: 0,
      cachedInputTokens: 0,
      outputTokens: 0,
      reasoningOutputTokens: 0,
      totalTokens: 0,
      estimatedUsd: null,
      cacheHitRate: null,
    },
    severityCounts: {},
    statusCounts: {},
    phaseCounts: {},
    modelCounts: {},
    trend: buildTrend([], [], now),
    recentScans: [],
    latestFindings: [],
    usageByScan: [],
  };
}

export class DashboardService {
  private readonly environment: NodeJS.ProcessEnv;
  private readonly stateDirectory: string;
  private readonly now: () => Date;
  private readonly runner?: DashboardServiceOptions["run"];
  private readonly readExportFile: (path: string) => Promise<string>;
  private cache?: { at: number; value: DashboardSnapshot };
  private inflight?: Promise<DashboardSnapshot>;

  constructor(options: DashboardServiceOptions = {}) {
    this.environment = options.environment ?? process.env;
    this.stateDirectory =
      options.stateDirectory ?? codexSecurityStateDirectory(this.environment);
    this.now = options.now ?? (() => new Date());
    this.runner = options.run;
    this.readExportFile =
      options.readExportFile ?? ((path) => readFile(path, "utf8"));
  }

  private async run(
    args: readonly string[],
    input?: string,
  ): Promise<JsonObject> {
    if (this.runner) return this.runner(args, input);
    const environment = workbenchEnvironment({
      ...this.environment,
      CODEX_SECURITY_STATE_DIR: this.stateDirectory,
    });
    const pluginRoot = await bundledPluginRoot();
    return runWorkbench(
      { pluginRoot, environment, stateDirectory: this.stateDirectory },
      args,
      input,
    );
  }

  private async collectPages(
    command: string,
    key: string,
    limit = 100,
    maxPages = 20,
  ): Promise<JsonObject[]> {
    const items: JsonObject[] = [];
    let offset = 0;
    for (let page = 0; page < maxPages; page += 1) {
      const result = await this.run([
        command,
        "--limit",
        String(limit),
        "--offset",
        String(offset),
      ]);
      const rows = Array.isArray(result[key]) ? result[key] : [];
      for (const row of rows) if (isRecord(row)) items.push(row as JsonObject);
      const next = result["nextOffset"];
      if (typeof next !== "number" || rows.length === 0) break;
      offset = next;
    }
    return items;
  }

  async snapshot(force = false): Promise<DashboardSnapshot> {
    const nowMs = this.now().getTime();
    if (!force && this.cache && nowMs - this.cache.at < 1500)
      return this.cache.value;
    if (this.inflight) return this.inflight;
    this.inflight = this.loadSnapshot().finally(() => {
      this.inflight = undefined;
    });
    const value = await this.inflight;
    this.cache = { at: this.now().getTime(), value };
    return value;
  }

  private async loadSnapshot(): Promise<DashboardSnapshot> {
    const now = this.now();
    const [rawScans, rawFindings, rawRepositories, database] =
      await Promise.all([
        this.collectPages("list-scans", "scans"),
        this.collectPages("list-global-findings", "findings"),
        this.collectPages("list-repositories", "repositories"),
        this.run(["database-info"]).catch((): JsonObject => ({})),
      ]);
    const scans = rawScans.map(normalizeDashboardScan);
    const findings = rawFindings.map(normalizeDashboardFinding);
    const repositories = rawRepositories.map(normalizeDashboardRepository);
    const snapshot = emptySnapshot(
      this.stateDirectory,
      text(database["databasePath"]),
      now.toISOString(),
      now,
    );
    snapshot.scans = scans;
    snapshot.findings = findings;
    snapshot.repositories = repositories;
    snapshot.totals.scans = scans.length;
    snapshot.totals.running = scans.filter(
      (scan) => scan.status === "running",
    ).length;
    snapshot.totals.completed = scans.filter(
      (scan) => scan.status === "completed",
    ).length;
    snapshot.totals.failed = scans.filter(
      (scan) => scan.status === "failed",
    ).length;
    snapshot.totals.canceled = scans.filter(
      (scan) => scan.status === "canceled",
    ).length;
    snapshot.totals.findings = findings.length;
    snapshot.totals.openFindings = findings.filter(
      (finding) => finding.status === "open",
    ).length;
    snapshot.totals.repositories = repositories.length;
    for (const scan of scans) {
      snapshot.statusCounts[scan.status] =
        (snapshot.statusCounts[scan.status] ?? 0) + 1;
      snapshot.phaseCounts[scan.phase] =
        (snapshot.phaseCounts[scan.phase] ?? 0) + 1;
      if (scan.model)
        snapshot.modelCounts[scan.model] =
          (snapshot.modelCounts[scan.model] ?? 0) + 1;
      snapshot.totals.inputTokens += scan.usage.inputTokens;
      snapshot.totals.cachedInputTokens += scan.usage.cachedInputTokens;
      snapshot.totals.outputTokens += scan.usage.outputTokens;
      snapshot.totals.reasoningOutputTokens += scan.usage.reasoningOutputTokens;
      snapshot.totals.totalTokens += scan.usage.totalTokens;
      if (scan.usage.estimatedUsd !== null) {
        snapshot.totals.estimatedUsd =
          (snapshot.totals.estimatedUsd ?? 0) + scan.usage.estimatedUsd;
      }
    }
    for (const finding of findings) {
      snapshot.severityCounts[finding.severity] =
        (snapshot.severityCounts[finding.severity] ?? 0) + 1;
    }
    snapshot.totals.cacheHitRate =
      snapshot.totals.inputTokens > 0
        ? snapshot.totals.cachedInputTokens / snapshot.totals.inputTokens
        : null;
    snapshot.trend = buildTrend(scans, findings, now);
    snapshot.recentScans = [...scans]
      .sort(
        (a, b) =>
          (timestampMs(b.startedAt) ?? 0) - (timestampMs(a.startedAt) ?? 0),
      )
      .slice(0, 8);
    snapshot.latestFindings = [...findings]
      .sort(
        (a, b) =>
          (timestampMs(b.createdAt ?? b.knownSince) ?? 0) -
          (timestampMs(a.createdAt ?? a.knownSince) ?? 0),
      )
      .slice(0, 8);
    snapshot.usageByScan = [...scans]
      .filter((scan) => scan.usage.available)
      .sort(
        (a, b) =>
          (timestampMs(b.startedAt) ?? 0) - (timestampMs(a.startedAt) ?? 0),
      )
      .slice(0, 30)
      .map((scan) => ({
        scanId: scan.scanId,
        repositoryName: scan.repositoryName,
        startedAt: scan.startedAt,
        model: scan.model,
        usage: scan.usage,
      }));
    return snapshot;
  }

  async scanDetail(scanId: string): Promise<DashboardScanDetail | null> {
    const raw = await this.run(["get-scan", "--scan-id", scanId]);
    const scanRaw = record(raw["scan"]);
    if (!scanRaw) return null;
    const scan = normalizeDashboardScan(scanRaw);
    const findings = jsonObjects(scanRaw["findings"]).map((item) =>
      normalizeDashboardFindingDetail(item),
    );
    const warnings = Array.isArray(scanRaw["warnings"])
      ? scanRaw["warnings"].filter(
          (item): item is string => typeof item === "string",
        )
      : [];
    return {
      scan,
      findings,
      recipe: record(raw["recipe"]),
      artifacts: record(scanRaw["artifacts"]),
      warnings,
      failureMessage: text(scanRaw["failureMessage"]),
      reportAvailable: scanRaw["reportAvailable"] === true,
      threatModelAvailable: scanRaw["threatModelAvailable"] === true,
      remediationAvailable: scanRaw["remediationAvailable"] === true,
      userContext: text(scanRaw["userContext"]),
      targetSummary: text(scanRaw["targetSummary"]),
      coverage: record(scanRaw["coverage"]),
    };
  }

  async findingDetail(
    id: string,
  ): Promise<DashboardFindingDetailResponse | null> {
    const snapshot = await this.snapshot();
    const summary = snapshot.findings.find(
      (finding) => finding.occurrenceId === id || finding.findingId === id,
    );
    if (!summary) return null;
    const detail = await this.scanDetail(summary.scanId);
    if (!detail) return null;
    const finding = detail.findings.find(
      (item) =>
        item.occurrenceId === summary.occurrenceId ||
        item.findingId === summary.findingId,
    );
    if (!finding) return null;
    return {
      finding: {
        ...finding,
        scanId: summary.scanId,
        targetId: finding.targetId ?? summary.targetId,
        targetPath: finding.targetPath ?? summary.targetPath,
        repositoryName: summary.repositoryName,
        locationPath: finding.locationPath ?? summary.locationPath,
        status: finding.status || summary.status,
        occurrenceCount: Math.max(
          finding.occurrenceCount,
          summary.occurrenceCount,
        ),
        confirmedInLatestScan: summary.confirmedInLatestScan,
        knownSince: finding.knownSince ?? summary.knownSince,
        createdAt: finding.createdAt ?? summary.createdAt,
        updatedAt: finding.updatedAt ?? summary.updatedAt,
      },
      scan: detail.scan,
    };
  }

  async exportScan(
    scanId: string,
    format: string,
  ): Promise<{ body: string; contentType: string; filename: string }> {
    const args = ["export-findings", "--scan-id", scanId, "--format", format];
    if (format === "md") args.push("--artifact", "threat-model");
    const result = await this.run(args);
    const exported = record(result["export"]);
    const path = text(exported?.["path"]);
    if (!path) throw new Error("Workbench export did not return a file path.");
    const body = await this.readExportFile(path);
    const contentType =
      format === "json"
        ? "application/json; charset=utf-8"
        : format === "csv"
          ? "text/csv; charset=utf-8"
          : format === "sarif"
            ? "application/sarif+json; charset=utf-8"
            : "text/markdown; charset=utf-8";
    return {
      body,
      contentType,
      filename: `codex-security-${scanId}.${format === "sarif" ? "sarif.json" : format}`,
    };
  }

  async config(): Promise<JsonObject> {
    const database = await this.run(["database-info"]).catch(
      (): JsonObject => ({}),
    );
    return {
      stateDirectory: this.stateDirectory,
      databasePath: text(database["databasePath"]),
      provider: "basalt",
      model: BASALT_DEFAULT_MODEL,
      contextWindow: BASALT_CONTEXT_WINDOW,
      version: "0.13.0",
    };
  }
}

const DASHBOARD_ROOT = fileURLToPath(
  new URL("../../dashboard/", import.meta.url),
);

const STATIC_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
};

function sendJson(
  response: ServerResponse,
  status: number,
  body: unknown,
): void {
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  });
  response.end(JSON.stringify(body));
}

function sendText(
  response: ServerResponse,
  status: number,
  body: string,
  contentType: string,
  extraHeaders: Record<string, string> = {},
): void {
  response.writeHead(status, {
    "content-type": contentType,
    "cache-control": "no-store",
    ...extraHeaders,
  });
  response.end(body);
}

async function serveStatic(
  pathname: string,
  response: ServerResponse,
): Promise<boolean> {
  const relative =
    pathname === "/" ? "index.html" : pathname.replace(/^\/+/u, "");
  if (!/^[a-zA-Z0-9._/-]+$/u.test(relative) || relative.includes(".."))
    return false;
  const filePath = join(DASHBOARD_ROOT, relative);
  try {
    const body = await readFile(filePath);
    const type = STATIC_TYPES[extname(filePath)] ?? "application/octet-stream";
    response.writeHead(200, {
      "content-type": type,
      "cache-control": "no-cache",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "content-security-policy":
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'",
    });
    response.end(body);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw error;
  }
}

export interface DashboardServerOptions extends DashboardServiceOptions {
  host?: string;
  port?: number;
}

export interface DashboardServer {
  url: string;
  service: DashboardService;
  close(): Promise<void>;
}

export async function startDashboardServer(
  options: DashboardServerOptions = {},
): Promise<DashboardServer> {
  const service = new DashboardService(options);
  const host = options.host ?? "127.0.0.1";
  const server = createServer(
    (request: IncomingMessage, response: ServerResponse) => {
      void (async () => {
        const url = new URL(request.url ?? "/", "http://127.0.0.1");
        const pathname = decodeURIComponent(url.pathname);
        if (request.method === "GET" && pathname === "/api/overview") {
          sendJson(
            response,
            200,
            await service.snapshot(url.searchParams.has("refresh")),
          );
          return;
        }
        if (request.method === "GET" && pathname === "/api/config") {
          sendJson(response, 200, await service.config());
          return;
        }
        if (request.method === "POST" && pathname === "/api/refresh") {
          sendJson(response, 200, await service.snapshot(true));
          return;
        }
        const scanMatch = /^\/api\/scans\/([^/]+)$/u.exec(pathname);
        if (request.method === "GET" && scanMatch) {
          const detail = await service.scanDetail(scanMatch[1]!);
          if (!detail) sendJson(response, 404, { error: "scan_not_found" });
          else sendJson(response, 200, detail);
          return;
        }
        const exportMatch = /^\/api\/export\/([^/]+)$/u.exec(pathname);
        if (request.method === "GET" && exportMatch) {
          const format = url.searchParams.get("format") ?? "json";
          if (!["json", "csv", "sarif", "md"].includes(format)) {
            sendJson(response, 400, { error: "unsupported_format" });
            return;
          }
          const exported = await service.exportScan(exportMatch[1]!, format);
          sendText(response, 200, exported.body, exported.contentType, {
            "content-disposition": `attachment; filename="${exported.filename}"`,
          });
          return;
        }
        const findingMatch = /^\/api\/findings\/([^/]+)$/u.exec(pathname);
        if (request.method === "GET" && findingMatch) {
          const detail = await service.findingDetail(findingMatch[1]!);
          if (!detail) sendJson(response, 404, { error: "finding_not_found" });
          else sendJson(response, 200, detail);
          return;
        }
        if (request.method === "GET" && !pathname.startsWith("/api/")) {
          if (await serveStatic(pathname, response)) return;
          if (!extname(pathname)) {
            if (await serveStatic("/", response)) return;
          }
        }
        sendJson(response, 404, { error: "not_found" });
      })().catch((error: unknown) => {
        if (!response.headersSent) {
          sendJson(response, 500, {
            error: "internal_error",
            message: error instanceof Error ? error.message : String(error),
          });
        } else {
          response.end();
        }
      });
    },
  );
  server.listen(options.port ?? 0, host);
  await new Promise<void>((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });
  const address = server.address();
  if (address === null || typeof address === "string") {
    server.close();
    throw new Error("Dashboard server did not bind a TCP port.");
  }
  return {
    url: `http://${host}:${address.port}`,
    service,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.closeAllConnections?.();
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}
