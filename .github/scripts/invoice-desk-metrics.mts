import { appendFileSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

function env(key: string) {
  const value = process.env[key];
  if (value === undefined) throw new Error(`Missing ${key}`);
  return value;
}

function integer(key: string) {
  const value = env(key).trim();
  if (!/^[+-]?\d+$/.test(value))
    throw new Error(`Expected an integer for ${key}`);
  return Number(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function record(value: unknown) {
  if (!isRecord(value)) throw new Error("Expected a JSON object");
  return value;
}

const root = env("RUNNER_TEMP");
const scan = join(root, "invoice-desk-scan");
const exitCode = integer("SCAN_EXIT_CODE");
const completed = exitCode === 0;

function readJson(file: string) {
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  // A killed scanner can stop halfway through a character inside a JSON string.
  // Parse the prefix first so readResult handles that incomplete result.
  const text = decoder.decode(readFileSync(file), { stream: true });
  const value = JSON.parse(text);
  decoder.decode();
  return record(value);
}

function readResult() {
  const file = join(root, "invoice-desk-result.json");
  const stats = statSync(file, { throwIfNoEntry: false });
  if (!stats?.isFile() || !stats.size) return {};
  try {
    return readJson(file);
  } catch (error) {
    if (!completed && error instanceof SyntaxError) return {};
    throw error;
  }
}

function tokenUsage(usage: unknown) {
  if (!isRecord(usage)) return null;
  const count = (n: unknown) =>
    typeof n === "number" && Number.isSafeInteger(n) && n >= 0 ? n : null;
  const input = count(usage["input_tokens"]);
  const cached = count(usage["cached_input_tokens"]);
  const written = count(usage["cache_write_input_tokens"]);
  const reported = usage["cache_write_input_tokens_reported"];
  // Both cache counters are subsets of input. Keep independent measurements.
  const inconsistent = input !== null && (cached ?? 0) + (written ?? 0) > input;
  return {
    input_tokens: input,
    cached_input_tokens: inconsistent ? null : cached,
    cache_write_input_tokens: inconsistent ? null : written,
    cache_write_input_tokens_reported:
      typeof reported === "boolean" ? reported : null,
    output_tokens: count(usage["output_tokens"]),
  };
}

function costRange(range: unknown) {
  if (!isRecord(range)) return null;
  const { min, max } = range;
  if (
    typeof min !== "number" ||
    !Number.isFinite(min) ||
    min < 0 ||
    (max !== null &&
      (typeof max !== "number" || !Number.isFinite(max) || max < min))
  )
    return null;
  return { ...range, min, max };
}

function paths(value: unknown = []) {
  if (!Array.isArray(value) || !value.every((path) => typeof path === "string"))
    throw new Error("Invalid scan scope paths");
  return value;
}

const result = readResult();
function resultSection(name: "turn" | "cost" | "coverage") {
  const value = result[name];
  if (!value || (Array.isArray(value) && value.length === 0)) return {};
  return record(value);
}

const levels = ["critical", "high", "medium", "low", "informational"] as const;
function findingMetrics() {
  const findingsBySeverity: Partial<Record<(typeof levels)[number], number>> =
    {};
  if (!completed) return { findings: null, findingsBySeverity };
  const findings = readJson(join(scan, "findings.json"))["findings"];
  if (!Array.isArray(findings)) throw new Error("Expected a findings array");
  for (const finding of findings) {
    const raw = record(record(finding)["severity"])["level"];
    const level = levels.find((name) => name === raw);
    if (level === undefined) throw new Error("Invalid finding severity");
    findingsBySeverity[level] = (findingsBySeverity[level] ?? 0) + 1;
  }
  return { findings: findings.length, findingsBySeverity };
}

const { includePaths, excludePaths } = completed
  ? record(record(readJson(join(scan, "scan-manifest.json"))["scan"])["scope"])
  : resultSection("coverage");

const metrics = {
  schemaVersion: 2,
  sourceSha: env("SOURCE_SHA"),
  workflowSha: env("GITHUB_SHA"),
  pullRequest: integer("PR_NUMBER") || null,
  cliVersion: env("CODEX_SECURITY_VERSION"),
  model: env("INVOICE_DESK_MODEL"),
  mode: env("INVOICE_DESK_MODE"),
  effort: env("INVOICE_DESK_EFFORT"),
  exitCode,
  completed,
  elapsedSeconds: integer("SCAN_ELAPSED_SECONDS"),
  packageCacheReusedFromPreviousRun: env("PREVIOUS_CACHE_HIT") === "true",
  packageCacheRestoredForScan: env("SCAN_CACHE_HIT") === "true",
  ...findingMetrics(),
  scope: {
    includePaths: paths(includePaths),
    excludePaths: paths(excludePaths),
  },
  tokenUsage: tokenUsage(resultSection("turn")["usage"]),
  estimatedUsdRange: costRange(resultSection("cost")["estimatedUsdRange"]),
  seedRecall: null,
};
writeFileSync(
  join(root, "invoice-desk-metrics.json"),
  JSON.stringify(metrics, null, 2) + "\n",
);

function outcome({ findings, findingsBySeverity, scope }: typeof metrics) {
  if (findings === null)
    return "The scan did not complete. Check the scan step and any saved reports; this is not a clean security result.";
  const rows = levels.map(
    (level) => `| ${level} | ${findingsBySeverity[level] ?? 0} |`,
  );
  return [
    `Scan completed. Reported findings: **${findings}**.`,
    "Scope:\n\n```json\n" + JSON.stringify(scope, null, 2) + "\n```",
    ["| Severity | Count |", "| --- | --- |", ...rows].join("\n"),
    "Download the report and metrics artifacts to compare distinct root causes with the ten seeded cases. Extra reports and duplicates need review; raw counts do not measure recall.",
  ].join("\n\n");
}
const summary = [
  "## Invoice Desk security scan",
  `Source commit: \`${metrics.sourceSha}\`.`,
  ...(metrics.pullRequest ? [`Pull request: #${metrics.pullRequest}.`] : []),
  `Scan elapsed: **${metrics.elapsedSeconds} seconds**. Package cache reused from an earlier run: **${metrics.packageCacheReusedFromPreviousRun}**.`,
  outcome(metrics),
  `Scanner: @openai/codex-security@${metrics.cliVersion}; OpenAI ${metrics.model}; ${metrics.mode} mode; ${metrics.effort} effort.`,
];
appendFileSync(env("GITHUB_STEP_SUMMARY"), summary.join("\n\n") + "\n");
