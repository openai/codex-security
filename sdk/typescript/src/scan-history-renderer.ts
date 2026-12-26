import { basename, relative } from "node:path";
import { stripVTControlCharacters } from "node:util";
import stringWidth from "string-width";
import { cliShellLabel, quoteCliPath } from "./cli-argument.js";
import { fitCell, wrapLine } from "./terminal-columns.js";
import { z } from "zod";
import { asRecord } from "./record.js";
import { formatCoverageScopeParts } from "./coverage-presentation.js";
import { CLI_NAME } from "./version.js";
import { historicalTime } from "./workbench/completion-time.js";

// Only describe fields the terminal renderer traverses. Older helpers can
// include additional metadata, and JSON output retains the original reply.
const record = z.looseObject({});
const records = z.array(record);
const strings = z.array(z.string());
const findingView = z.looseObject({
  severity: z
    .union([z.string(), z.object({ level: z.string() })])
    .transform((value) =>
      clean(typeof value === "string" ? value : value.level).toUpperCase(),
    ),
  beforeOccurrenceIds: strings.nullish(),
  afterOccurrenceIds: strings.nullish(),
  knownScanIds: strings.nullish(),
  matches: records.nullish(),
  related: records.nullish(),
  locations: records.nullish(),
});
const historyFindings = z.array(findingView);
const progress = z.looseObject({
  status: z.string(),
  discoveryDeadlineAt: z.iso.datetime().optional().catch(undefined),
  coverage: record.nullish(),
  lastObservedPhase: z
    .object({ phase: z.string(), observedAt: z.string() })
    .optional(),
});
const savedScope = z.object({
  mode: z.string(),
  includePaths: strings,
  excludePaths: strings,
  explicitExclusions: z.array(z.object({ pattern: z.string() })).optional(),
  deferredCount: z.number().optional(),
  deferredReview: z
    .array(z.object({ reason: z.string(), paths: strings }))
    .nullish(),
});
const historyViews = {
  list: z.object({
    scans: z.array(z.looseObject({ progress, targetPath: z.string() })),
  }),
  findings: z.looseObject({ findings: historyFindings }),
  finding: z.object({ finding: findingView }),
  compare: z.looseObject({
    findings: historyFindings,
    repository: z.string().nullish(),
    related: records.nullish(),
  }),
  "match-all": z.looseObject({ repository: z.string() }),
  show: z.looseObject({
    targetPath: z.string(),
    scanDir: z.string().nullish(),
    progress,
    findings: historyFindings,
    coverage: savedScope.nullish(),
    severityCounts: record.nullish(),
    artifacts: z.record(z.string(), z.string()).nullish(),
    failureMessage: z.string().nullish(),
    warnings: strings.nullish(),
    recipe: z
      .looseObject({
        config: record.nullish(),
        leadSources: strings.nullish(),
        knowledgeBasePaths: strings.nullish(),
        scanInputs: z
          .looseObject({
            knowledgeBase: z.looseObject({ documents: records }).nullish(),
          })
          .nullish(),
      })
      .nullish(),
  }),
};

export type HistoryCommand = keyof typeof historyViews;
type RendererOptions = {
  columns?: number;
  color?: boolean;
  now?: number;
  repository?: string;
  scanRoot?: string;
  showLinkedFindings?: boolean;
  missingRepositoryHistory?: boolean;
};

const STALE_SCAN_MILLISECONDS = 24 * 60 * 60 * 1_000;

const STATUS_STYLES: Record<string, { color: number; icon: string }> = {
  resolved: { color: 32, icon: "✓" },
  reopened: { color: 31, icon: "↻" },
  new: { color: 31, icon: "+" },
  persisting: { color: 33, icon: "●" },
  not_observed: { color: 36, icon: "○" },
  not_rescanned: { color: 36, icon: "○" },
  unknown: { color: 35, icon: "?" },
};

const SEVERITY_COLORS: Record<string, number> = {
  CRITICAL: 31,
  HIGH: 31,
  MEDIUM: 33,
  LOW: 36,
  INFORMATIONAL: 37,
};

const KNOWN_SINCE_DATE = new Intl.DateTimeFormat("en-US", {
  month: "short",
  day: "numeric",
  year: "numeric",
  timeZone: "UTC",
});

function clean(value: unknown): string {
  return String(value ?? "—")
    .replace(/\u001B\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, " ");
}

const severityOrder = Object.keys(SEVERITY_COLORS);
function bySeverity(a: string, b: string) {
  return (
    severityOrder.indexOf(a.toUpperCase()) -
    severityOrder.indexOf(b.toUpperCase())
  );
}
function quantity(count: unknown, noun: string, suffix = "s") {
  return `${clean(count)} ${noun}${count === 1 ? "" : suffix}`;
}

const shortId = (value: unknown) => clean(value).slice(0, 8);

function savedMilliseconds(value: string, rounding: "floor" | "ceil") {
  const time = historicalTime(value);
  if (!time) return Date.parse(value);
  const millis = Number(time.fraction.slice(0, 3).padEnd(3, "0"));
  // The workbench strips trailing zeros. Any remaining digits put activity
  // strictly after that millisecond.
  const roundUp = rounding === "ceil" && time.fraction.length > 3;
  return time.second * 1000 + millis + (roundUp ? 1 : 0);
}

export function savedScanElapsedMs(timestamp: string, now: number) {
  // Count only whole milliseconds that have elapsed since the saved time.
  return Math.max(0, now - savedMilliseconds(timestamp, "ceil"));
}

export function savedScanTimestamps(scan: Record<string, unknown>) {
  const { startedAt, finishedAt: finish } = asRecord(scan["lifecycle"]) ?? {};
  const start = typeof startedAt === "string" ? startedAt : scan["startedAt"];
  const updated = scan["updatedAt"];
  const times: [string, string][] = [];
  if (typeof start === "string") times.push(["started", start]);
  if (typeof finish === "string") times.push(["finished", finish]);
  if (typeof updated === "string" && updated !== start && updated !== finish)
    times.push(["updated", updated]);
  return times;
}

function historyStatus(value: z.infer<typeof progress>) {
  return value.status === "running" && value["pauseReason"] === "usage_limit"
    ? "paused"
    : clean(value.status);
}

export function renderScanHistory(
  reply: unknown,
  command: HistoryCommand,
  options: RendererOptions = {},
): string {
  const color = options.color ?? true;
  const width = Math.max(
    command === "list" ? 24 : 48,
    Math.min(options.columns ?? 96, 120),
  );
  const paint = (value: string, code: number): string =>
    color ? `\u001B[${code}m${value}\u001B[0m` : value;
  const dim = (value: string): string => paint(value, 90);
  const strong = (value: string): string => paint(value, 1);
  const accent = (value: string): string => paint(value, 36);
  const now = options.now ?? Date.now();
  const pauseMessage = ({ discoveryDeadlineAt }: z.infer<typeof progress>) => {
    const label = "Usage limit reached. Discovery deadline";
    if (!discoveryDeadlineAt)
      return `${label} unavailable. Cancel the paused scan and start a new one after the allowance resets.`;
    const utc = discoveryDeadlineAt
      .replace("T", " ")
      .replace(/(?:\.000)?Z$/u, " UTC");
    return now >= Date.parse(discoveryDeadlineAt)
      ? `${label} passed (${utc}). No new discovery. Comparing saved reviews for the report may still use tokens.`
      : `${label} ${utc}. Resume before then to continue discovery.`;
  };
  const separator = `  ${accent("·")}  `;
  const scanStatusLabel = (status: string) =>
    paint(
      `${status === "complete" ? "✓" : "●"} ${status.toUpperCase()}`,
      status === "complete"
        ? 32
        : status === "running"
          ? 36
          : status === "paused"
            ? 33
            : 31,
    );
  const labels: Record<HistoryCommand, string> = {
    list: "SCAN HISTORY",
    show: "SCAN DETAILS",
    findings:
      typeof asRecord(reply)?.["scanId"] === "string"
        ? "SCAN FINDINGS"
        : "REPOSITORY FINDINGS",
    finding: "FINDING DETAILS",
    compare: "SCAN COMPARISON",
    "match-all": "MATCH RESULTS",
  };
  // Only fold display text. Keep IDs and resume commands intact for copying.
  const display = (line: string) =>
    command === "list" && stringWidth(line) > width
      ? wrapLine(stripVTControlCharacters(line), width).join("\n")
      : line;
  const lines = [
    "",
    display(
      `  ${accent("◆")} ${strong("CODEX SECURITY")}  ${accent("/")}  ${strong(labels[command])}`,
    ),
    `  ${accent("━".repeat(width - 4))}`,
  ];

  const field = (label: string, value: string) =>
    lines.push(`  ${strong(label)}  ${value}`);
  const wrap = (
    value: string | readonly string[],
    indent: number,
    prefix?: string,
  ): void => {
    const available = width - indent - 2;
    const padding = " ".repeat(indent);
    // Keep quoted scope paths together and preserve their internal spaces.
    const words =
      typeof value === "string" ? clean(value).split(/\s+/) : value.map(clean);
    let line = "";
    function flush() {
      if (line) lines.push((prefix ?? padding) + line);
      prefix = undefined;
      line = "";
    }
    for (const word of words) {
      if (line && stringWidth(line) + 1 + stringWidth(word) <= available) {
        line += " " + word;
        continue;
      }
      for (const part of wrapLine(word, available, true)) {
        if (line) flush();
        line = part;
      }
    }
    flush();
  };

  const finding = (
    entry: z.infer<typeof findingView>,
    includeReason = true,
  ): void => {
    const {
      severity,
      matches,
      related,
      knownScanIds: scans,
      beforeOccurrenceIds: before,
      afterOccurrenceIds: after,
    } = entry;
    const label = severity === "INFORMATIONAL" ? "INFO" : severity;
    const badge = paint(label.padEnd(8), SEVERITY_COLORS[severity] ?? 37);
    wrap(clean(entry["title"]), 14, `    ${badge}  `);
    const location = entry.locations?.[0];
    const site = location?.["path"];
    const line = location?.["startLine"];
    const path =
      entry["path"] ??
      entry["locationPath"] ??
      (site ? `${site}${line ? `:${line}` : ""}` : "No source location");
    const details = [dim(clean(path))];
    if (before?.length || after?.length) {
      const left = before?.length ?? (entry["beforeOccurrenceId"] ? 1 : 0);
      const right = after?.length ?? (entry["afterOccurrenceId"] ? 1 : 0);
      details.push(`${left} → ${right}`);
    }
    if (
      command === "show" &&
      matches?.length &&
      typeof entry["knownSince"] === "string"
    ) {
      const since = savedMilliseconds(entry["knownSince"], "floor");
      if (Number.isFinite(since)) {
        const ids = scans?.length
          ? ` in ${shortId(scans[0])}${scans.length > 1 ? ` … ${shortId(scans.at(-1))}` : ""}`
          : "";
        details.push(
          strong(`Known since ${KNOWN_SINCE_DATE.format(since)}`) + ids,
        );
      }
    }
    lines.push(`              ${details.join(separator)}`);
    const expanded = command !== "show" || options.showLinkedFindings;
    const link = (
      item: Record<string, unknown>,
      kind: "MATCHED" | "RELATED",
    ) => {
      if (item["scanId"] != null)
        lines.push(
          `                ${strong(kind + " SCAN")} ${accent(shortId(item["scanId"]))}`,
        );
      if (item["title"]) wrap(`↳ ${clean(item["title"])}`, 18);
    };
    if (matches?.length && expanded) {
      lines.push(`              ${accent("↔")} ${strong("LINKED FINDINGS")}`);
      for (const match of matches) link(match, "MATCHED");
    }
    if (related?.length) {
      lines.push(
        `              ${accent("↔")} ${quantity(related.length, "related finding")}, kept separate`,
      );
      if (expanded)
        for (const relation of related) {
          link(relation, "RELATED");
          if (relation["reason"]) wrap(clean(relation["reason"]), 20);
        }
    }
    if (!includeReason || (matches?.length && !expanded)) return;
    let reason = entry["matchReason"] ?? entry["reason"];
    if (!matches?.length) {
      if (reason) wrap(`↳ ${clean(reason)}`, 14);
      return;
    }
    if (reason == null) {
      const reasons = matches.map((m) => m["reason"]).filter(Boolean);
      reason = [...new Set(reasons.map(clean))].join("; ");
    }
    if (reason) {
      lines.push(`                ${strong("SAME ROOT CAUSE")}`);
      wrap(clean(reason), 18);
    }
  };

  if (command === "list") {
    const { scans } = historyViews.list.parse(reply);
    const latest = scans.find((scan) => scan.progress.status === "complete")?.[
      "findingCount"
    ];
    const repositoryPaths = new Set(scans.map((scan) => scan.targetPath));
    const [target] = repositoryPaths;
    const root = options.scanRoot ?? options.repository ?? target ?? "";
    const multipleRepositories = repositoryPaths.size > 1;
    if (multipleRepositories && options.repository)
      repositoryPaths.add(options.repository);
    const wide = width >= (multipleRepositories ? 97 : 80);
    const repositoryLabel = (path: string): string => {
      const name = basename(clean(path));
      return wide && multipleRepositories ? fitCell(name, 18, "") : name;
    };
    const repositoriesByLabel = Map.groupBy(repositoryPaths, repositoryLabel);
    lines.push(
      display(
        `  ${strong(clean(basename(root)))}${separator}${quantity(scans.length, "scan")}${latest === undefined ? "" : `${separator}latest: ${quantity(latest, "finding")}`}`,
      ),
    );
    if (!multipleRepositories && target && target !== root) wrap([target], 4);
    lines.push("");
    if (wide) {
      lines.push(
        `  ${strong("SCAN".padEnd(36))} ${strong("DATE".padEnd(10))} ${strong("MODE".padEnd(8))}${multipleRepositories ? ` ${strong("REPOSITORY".padEnd(18))}` : ""} ${strong("FINDINGS")} ${strong("STATUS")}`,
      );
    }
    for (const scan of scans) {
      const status = historyStatus(scan.progress);
      const statusLabel = scanStatusLabel(status);
      const start = clean(scan["startedAt"]);
      const started = start.slice(0, /^\d{8}/u.test(start) ? 8 : 10);
      const findings = clean(scan["findingCount"]);
      const repositoryPath = scan.targetPath;
      const label = repositoryLabel(repositoryPath);
      const ambiguous = (repositoriesByLabel.get(label)?.length ?? 0) > 1;
      if (wide) {
        lines.push(
          `  ${clean(scan["scanId"]).padEnd(36)} ${started.padEnd(10)} ${clean(scan["mode"]).padEnd(8)}${multipleRepositories ? ` ${label}` : ""} ${findings.padEnd(8)} ${statusLabel}`,
        );
        if (ambiguous) wrap([repositoryPath], 4);
      } else {
        const id = clean(scan["scanId"]);
        lines.push(stringWidth(id) + 2 > width ? id : "  " + id);
        const summary = `${quantity(scan["findingCount"], "finding")}${separator}${statusLabel}`;
        const scanRepository = ambiguous ? clean(repositoryPath) : label;
        const location = multipleRepositories ? scanRepository + separator : "";
        const line = `    ${started}${separator}${location}${summary}`;
        if (location && stringWidth(line) > width) {
          lines.push(display(`    ${started}${separator}${summary}`));
          wrap([scanRepository], 4);
        } else {
          lines.push(display(line));
        }
      }
      if (status === "paused") wrap(pauseMessage(scan.progress), 4);
      const updatedAt = scan["updatedAt"];
      if (
        status === "running" &&
        typeof updatedAt === "string" &&
        savedScanElapsedMs(updatedAt, now) >= STALE_SCAN_MILLISECONDS
      ) {
        lines.push(display(`    ${dim(`Last activity: ${clean(updatedAt)}`)}`));
        if (
          (scan["mode"] === "deep" || scan["mode"] === "standard") &&
          scan["recipeAvailable"] === true &&
          scan["handoffStatus"] === "delivered" &&
          scan["continuationThreadId"]
        ) {
          const id = quoteCliPath(clean(scan["scanId"]));
          lines.push(
            `    If interrupted${cliShellLabel(id)}: ${CLI_NAME} scans resume ${id}`,
          );
        }
      }
    }
  } else if (command === "finding") {
    const { finding: entry } = historyViews[command].parse(reply);
    field("SCAN", clean(entry["scanId"]));
    field("REPOSITORY", clean(entry["targetPath"]));
    field("OCCURRENCE", clean(entry["occurrenceId"]));
    finding(entry);
    const triage = asRecord(entry["triage"]);
    field(
      "STATUS",
      [triage?.["status"], triage?.["closeReason"]]
        .filter(Boolean)
        .map(clean)
        .join(separator),
    );
    for (const [label, value] of [
      ["DECISION", triage?.["note"]],
      ["SUMMARY", entry["summary"]],
      ["REMEDIATION", entry["remediation"]],
    ] as const)
      if (value) wrap(clean(value), 15, `  ${strong(label.padEnd(11))}  `);

    const validation = asRecord(entry["validation"]);
    lines.push("", `  ${strong("VALIDATION PREVIEW")}`);
    for (const field of [
      "method",
      "status",
      "disposition",
      "result",
      "conclusion",
      "summary",
      "rationale",
      "detail",
      "assertions",
      "evidence",
      "evidenceRefs",
      "counterEvidence",
      "limitations",
    ]) {
      const refs = field === "evidenceRefs";
      const label = refs ? "EVIDENCE REFS" : field.toUpperCase();
      const keys = refs
        ? [field, "evidence_refs", "evidenceRef", "evidence_ref"]
        : [field];
      const items = keys
        .flatMap((key) => validation?.[key])
        .filter((item) => typeof item === "string")
        .map((item) => clean(item).trim())
        .filter(Boolean);
      if (field === "method" && !items.length)
        items.push("Unavailable in preview");
      const values = refs ? [...new Set(items)] : items;
      if (values.length)
        wrap(values.join(" · "), 19, `  ${strong(label.padEnd(15))}  `);
    }
    wrap("Details may be shortened or omitted. See report.md if available.", 2);
  } else if (command === "findings") {
    const result = historyViews[command].parse(reply);
    const findings = result.findings;
    const repository = result["repository"] ? clean(result["repository"]) : "";
    const scan = result["scanId"];
    const paged = typeof result["limit"] === "number";
    if (options.missingRepositoryHistory) {
      lines.push(`  No saved scan for ${repository}`);
    } else {
      lines.push(
        `  ${strong(scan ? clean(scan) : repository ? basename(repository) : "All repositories")}${separator}${quantity(findings.length, paged ? "finding" : "open finding")}`,
      );
    }
    for (const entry of findings) {
      const status = asRecord(entry["triage"])?.["status"] ?? entry["status"];
      const group = scan
        ? ""
        : entry["confirmedInLatestScan"]
          ? "Seen this scan"
          : "Not confirmed in latest scan";
      lines.push(
        "",
        `  ${strong([group, paged && status, !scan && !repository && entry["targetPath"]].filter(Boolean).map(clean).join(separator))}`,
      );
      finding(entry);
      if (typeof entry["occurrenceId"] === "string")
        lines.push(
          `              ${dim("Occurrence")} ${clean(entry["occurrenceId"])}`,
        );
    }
    if (typeof result["nextOffset"] === "number")
      lines.push(
        "",
        `  For more findings, repeat with --offset ${result["nextOffset"]}.`,
      );
  } else if (command === "show") {
    const result = historyViews[command].parse(reply);
    const status = historyStatus(result.progress);
    lines.push(
      `  ${strong(clean(basename(result.targetPath)))}${separator}${clean(result["scanId"])}`,
      `  ${scanStatusLabel(status)}${separator}${clean(result["mode"])}`,
    );
    for (const [label, time] of savedScanTimestamps(result))
      field(label.toUpperCase(), clean(time));
    const canonicalCoverage = result.coverage;
    const message = (label: string, value: string | readonly string[]) =>
      wrap(value, 11, `  ${label}  `);
    if (status === "paused") {
      message(
        strong("PAUSE"),
        result.progress.discoveryDeadlineAt
          ? `${pauseMessage(result.progress)} After the allowance resets, ask Codex to resume this scan ID in the owning thread.`
          : pauseMessage(result.progress),
      );
    }
    if (canonicalCoverage)
      message(strong("SCOPE"), formatCoverageScopeParts(canonicalCoverage));
    if (result.failureMessage)
      message(paint("ERROR", 31), result.failureMessage);
    for (const warning of result.warnings ?? [])
      message(paint("WARNING", 33), warning);
    if (result["parentScanId"])
      field("PARENT SCAN", shortId(result["parentScanId"]));
    const { severityCounts, recipe } = result;
    if (severityCounts) {
      const totals = Object.entries(severityCounts)
        .filter(([, count]) => count)
        .sort(([a], [b]) => bySeverity(a, b))
        .map(([severity, count]) => {
          const label = clean(severity).toUpperCase();
          return paint(
            `${clean(count)} ${label}`,
            SEVERITY_COLORS[label] ?? 37,
          );
        });
      lines.push(`  ${totals.join(separator)}`);
    }
    if (recipe?.["target"])
      field("SAVED SCOPE", clean(JSON.stringify(recipe["target"])));
    if (recipe?.["deepScan"])
      field("DEEP SCAN", clean(JSON.stringify(recipe["deepScan"])));
    if (recipe?.config && Object.keys(recipe.config).length) {
      const settings = Object.entries(recipe.config).map(
        ([key, value]) =>
          `${clean(key)}=${clean(typeof value === "object" ? JSON.stringify(value) : value)}`,
      );
      field("CONFIGURATION", settings.join(separator));
    }
    const { filesTotal, filesReviewed, closedRows, worklistRows } =
      result.progress.coverage ?? {};
    if (status === "complete") {
      if (filesTotal != null) {
        const estimate =
          result["sourceFileCountEstimated"] === true ? " (estimated)" : "";
        field("SOURCE FILES", `${clean(filesTotal)} in scope${estimate}`);
      }
      if (closedRows != null && worklistRows != null)
        field(
          "SOURCE REVIEW TASKS",
          `${clean(closedRows)} of ${clean(worklistRows)} closed`,
        );
      const deferred = canonicalCoverage?.deferredReview;
      lines.push(`  ${strong("DEFERRED REVIEW")}`);
      const count = canonicalCoverage?.deferredCount;
      if (!deferred && count !== undefined && count > 0) {
        wrap(`${quantity(count, "item")} deferred. Details unavailable.`, 4);
      } else if (!deferred?.length) {
        wrap(
          deferred || count === 0
            ? "None recorded in saved review state"
            : "Saved review state unavailable or unverifiable",
          4,
        );
      } else {
        for (const { reason, paths } of deferred) {
          wrap(reason, 6, "    • ");
          for (const path of paths) wrap([path], 6);
        }
      }
    } else {
      const observation = result.progress.lastObservedPhase;
      if (observation)
        field(
          "LAST REPORTED PHASE",
          clean(observation.phase) + separator + clean(observation.observedAt),
        );
      const parts = [];
      if (worklistRows && closedRows != null)
        parts.push(`${clean(closedRows)} of ${clean(worklistRows)} reviewed`);
      if (filesTotal != null) parts.push(quantity(filesTotal, "file"));
      if (parts.length) field("REVIEW", parts.join(separator));
    }
    if (typeof filesReviewed === "number" && filesReviewed > 0)
      field("FILES REVIEWED", `${filesReviewed} (recorded paths only)`);
    if (recipe?.knowledgeBasePaths?.length)
      field(
        "KNOWLEDGE BASE",
        recipe.knowledgeBasePaths.map((path) => dim(clean(path))).join(", "),
      );
    if (recipe?.leadSources) {
      const { leadWorkers, onLeadResolutionFailure, leadsSha256 } = recipe;
      field("SCAN INPUTS", dim(recipe.leadSources.map(clean).join(", ")));
      lines.push(`    Lead reviewer limit: ${clean(leadWorkers)}`);
      if (onLeadResolutionFailure !== undefined)
        lines.push(
          `    Missing dependency source: ${clean(onLeadResolutionFailure)}`,
        );
      if (leadsSha256 !== undefined)
        lines.push(`    sha256:${clean(leadsSha256)}`);
    }
    const inputs = recipe?.scanInputs;
    if (inputs) {
      const digest = inputs["scanPromptSha256"];
      field("SCAN INSTRUCTIONS", digest ? `sha256:${clean(digest)}` : "none");
      const knowledge = inputs.knowledgeBase;
      if (knowledge) {
        field("KNOWLEDGE SNAPSHOT", `sha256:${clean(knowledge["sha256"])}`);
        for (const { name, sha256 } of knowledge.documents)
          lines.push(`    ${clean(name)}  sha256:${clean(sha256)}`);
      }
    }
    const { artifacts, scanDir } = result;
    if (artifacts && Object.keys(artifacts).length > 0) {
      lines.push(`  ${strong("ARTIFACTS")}`);
      if (scanDir) lines.push(`    ${dim(clean(scanDir))}`);
      for (const [kind, path] of Object.entries(artifacts)) {
        const label = kind.replace(/([a-z])([A-Z])/g, "$1 $2").toUpperCase();
        const artifactPath = scanDir ? relative(scanDir, path) : path;
        lines.push(
          `    ${strong(clean(label).padEnd(15))}  ${dim(clean(artifactPath))}`,
        );
      }
    }
    const findings = result.findings;
    if (findings.length > 0) {
      const count =
        typeof result["findingCount"] === "number"
          ? result["findingCount"]
          : findings.length;
      lines.push(
        "",
        `  ${strong("FINDINGS")}  ${strong(
          result["findingsTruncated"] || count > findings.length
            ? `${findings.length} of ${count}`
            : String(count),
        )}`,
      );
      for (const entry of findings) {
        lines.push("");
        finding(entry);
      }
    }
  } else if (command === "compare") {
    const result = historyViews[command].parse(reply);
    if (result["repository"]) {
      lines.push(`  ${strong(clean(basename(result["repository"])))}`);
    }
    lines.push(
      `  ${shortId(result["beforeScanId"])} → ${shortId(result["afterScanId"])}`,
    );
    const groups = Map.groupBy(result.findings, (entry) => {
      const status = clean(entry["status"]).toLowerCase();
      if (
        status === "unknown" &&
        entry["reason"] ===
          "The affected path was excluded or outside the later scope."
      )
        return "not_rescanned";
      return Object.hasOwn(STATUS_STYLES, status) ? status : "unknown";
    });
    lines.push("");
    let summary = "";
    for (const [status, style] of Object.entries(STATUS_STYLES)) {
      const value = groups.get(status)?.length;
      if (!value) continue;
      const label = paint(
        `${style.icon} ${value} ${status.replaceAll("_", " ")}`,
        style.color,
      );
      if (summary && stringWidth(summary) + stringWidth(label) + 8 > width) {
        lines.push(`  ${summary}`);
        summary = "";
      }
      summary = summary ? `${summary}    ${label}` : label;
    }
    if (summary) lines.push(`  ${summary}`);

    for (const [status, style] of Object.entries(STATUS_STYLES)) {
      const group = groups.get(status);
      if (!group) continue;
      group.sort((a, b) => bySeverity(a.severity, b.severity));
      const title = `${style.icon} ${status.charAt(0).toUpperCase()}${status.slice(1).replaceAll("_", " ")}`;
      const heading = `${title} (${quantity(group.length, "finding")})`;
      const rule = "━".repeat(Math.max(2, width - heading.length - 8));
      lines.push("", `  ${paint(`━━ ${heading} ${rule}`, style.color)}`);
      if (status === "not_rescanned") {
        lines.push(`    ${accent("Outside follow-up scan coverage")}`);
      }
      for (const entry of group) {
        lines.push("");
        finding(entry, status !== "not_rescanned");
      }
    }
    const related = result.related;
    if (related?.length) {
      lines.push("", `  ${strong("Related findings, kept separate")}`);
      for (const relation of related) {
        wrap(
          `${clean(relation["beforeTitle"])} ↔ ${clean(relation["afterTitle"])}`,
          4,
        );
        wrap(clean(relation["reason"]), 6);
      }
    }
  } else {
    const result = historyViews[command].parse(reply);
    lines.push(
      `  ${strong(clean(basename(result.repository)))}`,
      "",
      `  ${paint("●", 36)} ${quantity(result["scanCount"], "scan")}    ${paint("↔", 36)} ${quantity(result["matchedPairs"], "comparison")}    ${paint("◆", 32)} ${quantity(result["findingMatches"], "root-cause match", "es")}`,
    );
    if (result["relatedPairs"] || result["uncertainPairs"]) {
      const related = result["relatedPairs"] ?? 0;
      const uncertain = result["uncertainPairs"] ?? 0;
      lines.push(
        `  ${quantity(related, "related pair")} recorded    ${quantity(uncertain, "uncertain pair")}`,
      );
    }
    if (result["unavailableScans"]) {
      lines.push(
        `  ${paint(`${quantity(result["unavailableScans"], "scan")} unavailable`, 33)}`,
      );
    }
  }

  return `${lines.join("\n")}\n\n`;
}
