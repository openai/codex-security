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

function record(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    throw new Error("Expected a JSON object");
  return value as Record<string, unknown>;
}

const root = env("RUNNER_TEMP");
const completed = env("SCAN_EXIT_CODE") === "0";

function readJson(file: string) {
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  // A killed scanner can stop halfway through a character inside a JSON string.
  // Parse the prefix first so readDocument handles that incomplete result.
  const text = decoder.decode(readFileSync(file), { stream: true });
  const value = JSON.parse(text);
  decoder.decode();
  return record(value);
}

function readDocument(name: "result" | "findings" | "coverage") {
  if (name !== "result")
    return readJson(join(root, "invoice-desk-scan", `${name}.json`));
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

// Retain the existing ASCII escapes in both the metrics and the summary scope.
function json(value: unknown) {
  return JSON.stringify(value, null, 2).replace(
    /[\u007f-\uffff]/g,
    (unit) => "\\u" + unit.charCodeAt(0).toString(16).padStart(4, "0"),
  );
}

function tokenUsage(value: unknown) {
  if (value == null) return null;
  const usage = record(value);
  const fields = [
    "input_tokens",
    "cached_input_tokens",
    "cache_write_input_tokens",
    "cache_write_input_tokens_reported",
    "output_tokens",
  ];
  return Object.fromEntries(fields.map((key) => [key, usage[key] ?? null]));
}

const result = readDocument("result");
function resultSection(name: "turn" | "cost" | "coverage") {
  const value = result[name];
  if (!value || (Array.isArray(value) && value.length === 0)) return {};
  return record(value);
}

const findings = completed ? readDocument("findings")["findings"] : [];
if (!Array.isArray(findings)) throw new Error("Expected a findings array");
const counts: Record<string, number> = Object.create(null);
for (const finding of findings) {
  const level = finding.severity.level;
  if (level === undefined || (typeof level === "object" && level !== null))
    throw new Error("Invalid finding severity");
  counts[level] = (counts[level] ?? 0) + 1;
}
const { includePaths = [], excludePaths = [] } = completed
  ? readDocument("coverage")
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
  exitCode: integer("SCAN_EXIT_CODE"),
  completed,
  elapsedSeconds: integer("SCAN_ELAPSED_SECONDS"),
  packageCacheReusedFromPreviousRun: env("PREVIOUS_CACHE_HIT") === "true",
  packageCacheRestoredForScan: env("SCAN_CACHE_HIT") === "true",
  findings: completed ? findings.length : null,
  findingsBySeverity: counts,
  scope: { includePaths, excludePaths },
  tokenUsage: tokenUsage(resultSection("turn")["usage"]),
  estimatedUsdRange: resultSection("cost")["estimatedUsdRange"] ?? null,
  seedRecall: null,
};
writeFileSync(join(root, "invoice-desk-metrics.json"), json(metrics) + "\n");

const levels = ["critical", "high", "medium", "low", "informational"];
const outcome = completed
  ? [
      `Scan completed. Reported findings: **${metrics.findings}**.`,
      "Scope:",
      "```json\n" + json(metrics.scope) + "\n```",
      [
        "| Severity | Count |",
        "| --- | --- |",
        ...levels.map((level) => `| ${level} | ${counts[level] ?? 0} |`),
      ].join("\n"),
      "Download the report and metrics artifacts to compare distinct root causes with the ten seeded cases. Extra reports and duplicates need review; raw counts do not measure recall.",
    ]
  : [
      "The scan did not complete. Check the scan step and any saved reports; this is not a clean security result.",
    ];
const cache = metrics.packageCacheReusedFromPreviousRun ? "True" : "False";
const summary = [
  "## Invoice Desk security scan",
  `Source commit: \`${metrics.sourceSha}\`.`,
  ...(metrics.pullRequest ? [`Pull request: #${metrics.pullRequest}.`] : []),
  `Scan elapsed: **${metrics.elapsedSeconds} seconds**. Package cache reused from an earlier run: **${cache}**.`,
  ...outcome,
  `Scanner: @openai/codex-security@${metrics.cliVersion}; OpenAI ${metrics.model}; ${metrics.mode} mode; ${metrics.effort} effort.`,
];
appendFileSync(env("GITHUB_STEP_SUMMARY"), summary.join("\n\n") + "\n");
