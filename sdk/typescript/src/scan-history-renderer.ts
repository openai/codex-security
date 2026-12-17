import { basename, relative } from "node:path";
import stringWidth from "string-width";
import { cliShellLabel, quoteCliPath } from "./cli-argument.js";
import { fitCell, graphemes } from "./terminal-columns.js";
import { z } from "zod";
import { asRecord } from "./record.js";
import type { JsonObject } from "./config.js";
import { formatCoverageScopeParts } from "./coverage-presentation.js";

// Only describe fields the terminal renderer traverses. Older helpers can
// include additional metadata, and JSON output retains the original reply.
const record = z.looseObject({});
const strings = z.array(z.string());
const findingView = z.looseObject({
  severity: z.union([z.string(), z.object({ level: z.string() })]),
  beforeOccurrenceIds: strings.nullish(),
  afterOccurrenceIds: strings.nullish(),
  knownScanIds: strings.nullish(),
  matches: z.array(record).nullish(),
  related: z.array(record).nullish(),
  locations: z.array(record).nullish(),
});
const historyFindings = z.array(findingView);
const progress = z.looseObject({
  status: z.string(),
  coverage: record.nullish(),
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
  list: z.object({ scans: z.array(z.looseObject({ progress })) }),
  findings: z.looseObject({ findings: historyFindings }),
  compare: z.looseObject({
    findings: historyFindings,
    repository: z.string().nullish(),
    related: z.array(record).nullish(),
  }),
  "match-all": z.looseObject({ repository: z.string() }),
  show: z.looseObject({
    targetPath: z.string(),
    scanDir: z.string().nullish(),
    progress,
    findings: historyFindings,
    coverage: savedScope.nullish(),
    severityCounts: record.nullish(),
    artifacts: record.nullish(),
    recipe: z
      .looseObject({
        config: record.nullish(),
        knowledgeBasePaths: strings.nullish(),
        scanInputs: z
          .looseObject({
            knowledgeBase: z
              .looseObject({ documents: z.array(record) })
              .nullish(),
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
  return String(value)
    .replace(/\u001B\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, " ");
}

function findingSeverity({ severity }: z.infer<typeof findingView>): string {
  return clean(
    typeof severity === "string" ? severity : severity.level,
  ).toUpperCase();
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

export function renderScanHistory(
  reply: JsonObject,
  command: HistoryCommand,
  options: RendererOptions = {},
): string {
  const color = options.color ?? true;
  const width = Math.max(48, Math.min(options.columns ?? 96, 120));
  const paint = (value: string, code: number): string =>
    color ? `\u001B[${code}m${value}\u001B[0m` : value;
  const dim = (value: string): string => paint(value, 90);
  const strong = (value: string): string => paint(value, 1);
  const accent = (value: string): string => paint(value, 36);
  const labels: Record<HistoryCommand, string> = {
    list: "SCAN HISTORY",
    show: "SCAN DETAILS",
    findings: "REPOSITORY FINDINGS",
    compare: "SCAN COMPARISON",
    "match-all": "MATCH RESULTS",
  };
  const lines = [
    "",
    `  ${accent("◆")} ${strong("CODEX SECURITY")}  ${accent("/")}  ${strong(labels[command])}`,
    `  ${accent("━".repeat(width - 4))}`,
  ];

  const wrap = (
    value: string | readonly string[],
    indent: number,
    prefix?: string,
  ): void => {
    const available = width - indent - 2;
    let line = "";
    let lineWidth = 0;
    const words =
      typeof value === "string" ? clean(value).split(/\s+/) : value.map(clean);
    for (const word of words) {
      if (line.length > 0 && lineWidth + stringWidth(word) + 1 > available) {
        lines.push(`${prefix || " ".repeat(indent)}${line}`);
        prefix = undefined;
        line = "";
        lineWidth = 0;
      }
      if (line.length > 0) {
        line += " ";
        lineWidth += 1;
      }
      for (const { segment } of graphemes.segment(word)) {
        const segmentWidth = stringWidth(segment);
        if (lineWidth + segmentWidth > available) {
          lines.push(`${prefix || " ".repeat(indent)}${line}`);
          prefix = undefined;
          line = "";
          lineWidth = 0;
        }
        line += segment;
        lineWidth += segmentWidth;
      }
    }
    if (line.length > 0) {
      lines.push(`${prefix || " ".repeat(indent)}${line}`);
    }
  };

  const finding = (
    entry: z.infer<typeof findingView>,
    includeReason = true,
  ): void => {
    const severity = findingSeverity(entry);
    const title = clean(entry["title"]);
    const label = severity === "INFORMATIONAL" ? "INFO" : severity;
    const badge = paint(label.padEnd(8), SEVERITY_COLORS[severity] ?? 37);
    wrap(title, 14, `    ${badge}  `);
    const before = entry["beforeOccurrenceIds"];
    const after = entry["afterOccurrenceIds"];
    const grouped =
      before?.length || after?.length
        ? `  ${accent("·")}  ${before?.length ?? (entry["beforeOccurrenceId"] ? 1 : 0)} → ${after?.length ?? (entry["afterOccurrenceId"] ? 1 : 0)}`
        : "";
    const matches = entry["matches"];
    const related = entry["related"];
    const knownScanIds = entry["knownScanIds"];
    const knownScans = knownScanIds?.length
      ? ` in ${clean(knownScanIds[0]).slice(0, 8)}${knownScanIds.length > 1 ? ` … ${clean(knownScanIds[knownScanIds.length - 1]).slice(0, 8)}` : ""}`
      : "";
    const knownSince =
      command === "show" && matches?.length && entry["knownSince"]
        ? `  ${accent("·")}  ${strong(`Known since ${KNOWN_SINCE_DATE.format(new Date(clean(entry["knownSince"])))}`)}${knownScans}`
        : "";
    const location = entry.locations?.[0];
    const path =
      entry["path"] ??
      entry["locationPath"] ??
      `${location?.["path"]}${location?.["startLine"] ? `:${location["startLine"]}` : ""}`;
    lines.push(`              ${dim(clean(path))}${grouped}${knownSince}`);
    const showLinkedFindings = command !== "show" || options.showLinkedFindings;
    if (matches?.length && showLinkedFindings) {
      lines.push(`              ${accent("↔")} ${strong("LINKED FINDINGS")}`);
      for (const match of matches) {
        lines.push(
          `                ${strong("MATCHED SCAN")} ${accent(clean(match["scanId"]).slice(0, 8))}`,
        );
        wrap(`↳ ${clean(match["title"])}`, 18);
      }
    }
    if (related?.length) {
      lines.push(
        `              ${accent("↔")} ${related.length} related finding${related.length === 1 ? "" : "s"}, kept separate`,
      );
      if (showLinkedFindings) {
        for (const relation of related) {
          if (relation["scanId"] !== undefined) {
            lines.push(
              `                ${strong("RELATED SCAN")} ${accent(clean(relation["scanId"]).slice(0, 8))}`,
            );
          }
          wrap(`↳ ${clean(relation["title"])}`, 18);
          wrap(clean(relation["reason"]), 20);
        }
      }
    }
    const reason =
      entry["matchReason"] ??
      entry["reason"] ??
      (matches?.length
        ? [...new Set(matches.map((match) => clean(match["reason"])))].join(
            "; ",
          )
        : undefined);
    if (includeReason && reason && (!matches?.length || showLinkedFindings)) {
      if (matches?.length) {
        lines.push(`                ${strong("SAME ROOT CAUSE")}`);
        wrap(clean(reason), 18);
      } else {
        wrap(`↳ ${clean(reason)}`, 14);
      }
    }
  };

  if (command === "list") {
    const result = historyViews[command].parse(reply);
    const scans = result["scans"];
    const latest = scans.find((scan) => scan.progress.status === "complete")?.[
      "findingCount"
    ];
    const repositoryPaths = new Set(
      scans.map((scan) => String(scan["targetPath"])),
    );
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
      `  ${strong(clean(basename(root)))}  ${accent("·")}  ${scans.length} ${scans.length === 1 ? "scan" : "scans"}${latest === undefined ? "" : `  ${accent("·")}  latest: ${clean(latest)} finding${latest === 1 ? "" : "s"}`}`,
    );
    if (!multipleRepositories && target && target !== root) wrap([target], 4);
    lines.push("");
    if (wide) {
      lines.push(
        `  ${strong("SCAN".padEnd(36))} ${strong("DATE".padEnd(10))} ${strong("MODE".padEnd(8))}${multipleRepositories ? ` ${strong("REPOSITORY".padEnd(18))}` : ""} ${strong("FINDINGS")} ${strong("STATUS")}`,
      );
    }
    for (const scan of scans) {
      const status = clean(scan.progress.status);
      const complete = status === "complete";
      const statusColor = complete ? 32 : status === "running" ? 36 : 31;
      const statusLabel = paint(
        `${complete ? "✓" : "●"} ${status.toUpperCase()}`,
        statusColor,
      );
      const started = clean(scan["startedAt"]).slice(0, 10);
      const findings = clean(scan["findingCount"]);
      const repositoryPath = String(scan["targetPath"]);
      const label = repositoryLabel(repositoryPath);
      const ambiguous = repositoriesByLabel.get(label)!.length > 1;
      if (wide) {
        lines.push(
          `  ${clean(scan["scanId"]).padEnd(36)} ${started.padEnd(10)} ${clean(scan["mode"]).padEnd(8)}${multipleRepositories ? ` ${label}` : ""} ${findings.padEnd(8)} ${statusLabel}`,
        );
        if (ambiguous) wrap([repositoryPath], 4);
      } else {
        lines.push(`  ${clean(scan["scanId"])}`);
        const separator = `  ${accent("·")}  `;
        const summary = `${findings} finding${scan["findingCount"] === 1 ? "" : "s"}${separator}${statusLabel}`;
        const scanRepository = ambiguous ? clean(repositoryPath) : label;
        const location = multipleRepositories ? scanRepository + separator : "";
        const line = `    ${started}${separator}${location}${summary}`;
        if (location && stringWidth(line) > width) {
          lines.push(`    ${started}${separator}${summary}`);
          wrap([scanRepository], 4);
        } else {
          lines.push(line);
        }
      }
      const updatedAt = scan["updatedAt"];
      if (
        status === "running" &&
        typeof updatedAt === "string" &&
        (options.now ?? Date.now()) - Date.parse(updatedAt) >=
          STALE_SCAN_MILLISECONDS
      ) {
        lines.push(`    ${dim(`Last activity: ${clean(updatedAt)}`)}`);
        if (
          (scan["mode"] === "deep" || scan["mode"] === "standard") &&
          scan["recipeAvailable"] === true &&
          scan["handoffStatus"] === "delivered" &&
          scan["continuationThreadId"]
        ) {
          const id = quoteCliPath(clean(scan["scanId"]));
          lines.push(
            `    If interrupted${cliShellLabel(id)}: codex-security scans resume ${id}`,
          );
        }
      }
    }
  } else if (command === "findings") {
    const result = historyViews[command].parse(reply);
    const findings = result["findings"];
    const repository = clean(result["repository"]);
    if (options.missingRepositoryHistory) {
      lines.push(`  No saved scan for ${repository}`);
    } else {
      lines.push(
        `  ${strong(basename(repository))}  ${accent("·")}  ${findings.length} open finding${findings.length === 1 ? "" : "s"}`,
      );
    }
    for (const entry of findings) {
      lines.push(
        "",
        `  ${strong(entry["confirmedInLatestScan"] ? "Seen this scan" : "Not confirmed in latest scan")}`,
      );
      finding(entry);
      if (typeof entry["occurrenceId"] === "string")
        lines.push(
          `              ${dim("Occurrence")} ${clean(entry["occurrenceId"])}`,
        );
    }
  } else if (command === "show") {
    const result = historyViews[command].parse(reply);
    const status = clean(result.progress.status);
    const statusColor =
      status === "complete" ? 32 : status === "running" ? 36 : 31;
    lines.push(
      `  ${strong(clean(basename(result["targetPath"])))}  ${accent("·")}  ${clean(result["scanId"])}`,
      `  ${paint(`${status === "complete" ? "✓" : "●"} ${status.toUpperCase()}`, statusColor)}  ${accent("·")}  ${clean(result["mode"])}`,
    );
    for (const [label, time] of savedScanTimestamps(result))
      lines.push(`  ${strong(label.toUpperCase())}  ${clean(time)}`);
    const canonicalCoverage = result.coverage;
    if (canonicalCoverage) {
      wrap(
        formatCoverageScopeParts(canonicalCoverage),
        11,
        `  ${strong("SCOPE")}  `,
      );
    }
    if (result["failureMessage"]) {
      wrap(String(result["failureMessage"]), 11, `  ${paint("ERROR", 31)}  `);
    }
    const warnings = result["warnings"];
    if (Array.isArray(warnings)) {
      for (const warning of warnings) {
        if (typeof warning === "string") {
          wrap(warning, 11, `  ${paint("WARNING", 33)}  `);
        }
      }
    }
    if (result["parentScanId"]) {
      lines.push(
        `  ${strong("PARENT SCAN")}  ${clean(result["parentScanId"]).slice(0, 8)}`,
      );
    }
    const summary = result["severityCounts"];
    if (summary) {
      lines.push(
        `  ${Object.entries(summary)
          .filter(([, count]) => count)
          .sort(
            ([left], [right]) =>
              Object.keys(SEVERITY_COLORS).indexOf(left.toUpperCase()) -
              Object.keys(SEVERITY_COLORS).indexOf(right.toUpperCase()),
          )
          .map(([severity, count]) => {
            const label = clean(severity).toUpperCase();
            return paint(
              `${clean(count)} ${label}`,
              SEVERITY_COLORS[label] ?? 37,
            );
          })
          .join(`  ${accent("·")}  `)}`,
      );
    }
    const recipe = result["recipe"];
    const target = recipe?.["target"];
    if (target) {
      lines.push(
        `  ${strong("SAVED SCOPE")}  ${clean(JSON.stringify(target))}`,
      );
    }
    const deepScan = recipe?.["deepScan"];
    if (deepScan) {
      lines.push(
        `  ${strong("DEEP SCAN")}  ${clean(JSON.stringify(deepScan))}`,
      );
    }
    const config = recipe?.["config"];
    if (config && Object.keys(config).length > 0) {
      lines.push(
        `  ${strong("CONFIGURATION")}  ${Object.entries(config)
          .map(([key, value]) => {
            return `${clean(key)}=${clean(typeof value === "object" ? JSON.stringify(value) : value)}`;
          })
          .join(`  ${accent("·")}  `)}`,
      );
    }
    const coverage = result.progress.coverage;
    if (status === "complete") {
      if (coverage?.["filesTotal"] != null) {
        const estimate =
          result["sourceFileCountEstimated"] === true ? " (estimated)" : "";
        lines.push(
          `  ${strong("SOURCE FILES")}  ${clean(coverage["filesTotal"])} in scope${estimate}`,
        );
      }
      if (
        coverage?.["closedRows"] != null &&
        coverage["worklistRows"] != null
      ) {
        lines.push(
          `  ${strong("SOURCE REVIEW TASKS")}  ${clean(coverage["closedRows"])} of ${clean(coverage["worklistRows"])} closed`,
        );
      }
      const deferred = canonicalCoverage?.deferredReview;
      lines.push(`  ${strong("DEFERRED REVIEW")}`);
      const count = canonicalCoverage?.deferredCount;
      if (!deferred && count !== undefined && count > 0) {
        wrap(
          `${count} ${count === 1 ? "item" : "items"} deferred. Details unavailable.`,
          4,
        );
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
    } else if (coverage) {
      const parts = [
        ...(coverage["worklistRows"] == null
          ? []
          : [
              `${clean(coverage["closedRows"])} of ${clean(coverage["worklistRows"])} reviewed`,
            ]),
        ...(coverage["filesTotal"] == null
          ? []
          : [
              `${clean(coverage["filesTotal"])} file${coverage["filesTotal"] === 1 ? "" : "s"}`,
            ]),
      ];
      if (parts.length > 0) {
        lines.push(
          `  ${strong("REVIEW")}  ${parts.join(`  ${accent("·")}  `)}`,
        );
      }
    }
    const knowledgeBase = recipe?.["knowledgeBasePaths"];
    if (knowledgeBase?.length) {
      lines.push(
        `  ${strong("KNOWLEDGE BASE")}  ${knowledgeBase.map((path) => dim(clean(path))).join(", ")}`,
      );
    }
    if (Array.isArray(recipe?.["leadSources"])) {
      lines.push(
        `  ${strong("SCAN INPUTS")}  ${dim(recipe["leadSources"].map(clean).join(", "))}`,
        `    Lead reviewer limit: ${clean(recipe["leadWorkers"])}`,
      );
      if (recipe["onLeadResolutionFailure"] !== undefined)
        lines.push(
          `    Missing dependency source: ${clean(recipe["onLeadResolutionFailure"])}`,
        );
      if (recipe["leadsSha256"] !== undefined)
        lines.push(`    sha256:${clean(recipe["leadsSha256"])}`);
    }
    const inputs = recipe?.["scanInputs"];
    if (inputs) {
      lines.push(
        `  ${strong("SCAN INSTRUCTIONS")}  ${inputs["scanPromptSha256"] ? `sha256:${clean(inputs["scanPromptSha256"])}` : "none"}`,
      );
      const knowledge = inputs["knowledgeBase"];
      if (knowledge) {
        lines.push(
          `  ${strong("KNOWLEDGE SNAPSHOT")}  sha256:${clean(knowledge["sha256"])}`,
        );
        for (const document of knowledge["documents"]) {
          lines.push(
            `    ${clean(document["name"])}  sha256:${clean(document["sha256"])}`,
          );
        }
      }
    }
    const artifacts = result["artifacts"];
    if (artifacts && Object.keys(artifacts).length > 0) {
      lines.push(`  ${strong("ARTIFACTS")}`);
      const scanDirectory = result["scanDir"];
      if (scanDirectory) lines.push(`    ${dim(clean(scanDirectory))}`);
      for (const [kind, path] of Object.entries(artifacts)) {
        const label = kind.replace(/([a-z])([A-Z])/g, "$1 $2").toUpperCase();
        const artifactPath = scanDirectory
          ? relative(scanDirectory, String(path))
          : String(path);
        lines.push(
          `    ${strong(clean(label).padEnd(15))}  ${dim(clean(artifactPath))}`,
        );
      }
    }
    const findings = result["findings"];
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
      `  ${clean(result["beforeScanId"]).slice(0, 8)} → ${clean(result["afterScanId"]).slice(0, 8)}`,
    );
    const groups = Map.groupBy(result["findings"], (entry) =>
      entry["status"] === "unknown" &&
      entry["reason"] ===
        "The affected path was excluded or outside the later scope."
        ? "not_rescanned"
        : String(entry["status"]).toLowerCase(),
    );
    lines.push("");
    let summaryLine = "  ";
    let summaryLength = 2;
    for (const [status, style] of Object.entries(STATUS_STYLES)) {
      const value = groups.get(status)?.length;
      if (!value) continue;
      const label = `${style.icon} ${clean(value)} ${status.replaceAll("_", " ")}`;
      if (summaryLength > 2 && summaryLength + label.length + 4 > width - 2) {
        lines.push(summaryLine);
        summaryLine = "  ";
        summaryLength = 2;
      }
      summaryLine += `${summaryLength > 2 ? "    " : ""}${paint(label, style.color)}`;
      summaryLength += label.length + (summaryLength > 2 ? 4 : 0);
    }
    if (summaryLength > 2) lines.push(summaryLine);

    for (const status of Object.keys(STATUS_STYLES)) {
      const group = groups.get(status);
      if (!group) continue;
      group.sort(
        (first, second) =>
          Object.keys(SEVERITY_COLORS).indexOf(findingSeverity(first)) -
          Object.keys(SEVERITY_COLORS).indexOf(findingSeverity(second)),
      );
      const style = STATUS_STYLES[status]!;
      const title = `${style.icon} ${status[0]!.toUpperCase()}${status.slice(1).replaceAll("_", " ")}`;
      const heading = `${title} (${group.length} finding${group.length === 1 ? "" : "s"})`;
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
    const related = result["related"];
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
      `  ${strong(clean(basename(result["repository"])))}`,
      "",
      `  ${paint("●", 36)} ${clean(result["scanCount"])} scan${result["scanCount"] === 1 ? "" : "s"}    ${paint("↔", 36)} ${clean(result["matchedPairs"])} comparison${result["matchedPairs"] === 1 ? "" : "s"}    ${paint("◆", 32)} ${clean(result["findingMatches"])} root-cause match${result["findingMatches"] === 1 ? "" : "es"}`,
    );
    if (result["relatedPairs"] || result["uncertainPairs"]) {
      const related = result["relatedPairs"] ?? 0;
      const uncertain = result["uncertainPairs"] ?? 0;
      lines.push(
        `  ${clean(related)} related pair${related === 1 ? "" : "s"} recorded    ${clean(uncertain)} uncertain pair${uncertain === 1 ? "" : "s"}`,
      );
    }
    if (result["unavailableScans"]) {
      lines.push(
        `  ${paint(`${clean(result["unavailableScans"])} scan${result["unavailableScans"] === 1 ? "" : "s"} unavailable`, 33)}`,
      );
    }
  }

  return `${lines.join("\n")}\n\n`;
}
