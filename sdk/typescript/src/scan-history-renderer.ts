import { basename, relative } from "node:path";
import stringWidth from "string-width";
import { cliShellLabel, quoteCliPath } from "./cli-argument.js";
import { fitCell, graphemes } from "./terminal-columns.js";
import { asRecord } from "./record.js";
import type { JsonObject } from "./config.js";
import {
  formatCoverageScopeParts,
  type CoverageSummary,
} from "./coverage-presentation.js";

export type HistoryCommand =
  "list" | "show" | "findings" | "compare" | "match-all";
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

const severityOrder = Object.keys(SEVERITY_COLORS);
const severityRank = (level: string) =>
  severityOrder.indexOf(level.toUpperCase());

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

function findingSeverity(finding: JsonObject): string {
  const severity = finding["severity"];
  return clean(
    typeof severity === "string" ? severity : (severity as JsonObject)["level"],
  ).toUpperCase();
}

export function savedScanTimestamps(scan: JsonObject) {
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
  result: JsonObject,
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
  const separator = `  ${accent("·")}  `;
  const shortId = (id: unknown) => clean(id).slice(0, 8);
  const statusBadge = (status: string) => {
    const complete = status === "complete";
    return paint(
      `${complete ? "✓" : "●"} ${status.toUpperCase()}`,
      complete ? 32 : status === "running" ? 36 : 31,
    );
  };

  const wrap = (
    value: string | readonly string[],
    indent: number,
    prefix?: string,
  ): void => {
    const available = width - indent - 2;
    let line = "";
    let lineWidth = 0;
    const flush = () => {
      lines.push(`${prefix || " ".repeat(indent)}${line}`);
      prefix = undefined;
      line = "";
      lineWidth = 0;
    };
    const words =
      typeof value === "string" ? clean(value).split(/\s+/) : value.map(clean);
    for (const word of words) {
      if (line && lineWidth + stringWidth(word) + 1 > available) flush();
      if (line) {
        line += " ";
        lineWidth += 1;
      }
      for (const { segment } of graphemes.segment(word)) {
        const segmentWidth = stringWidth(segment);
        if (lineWidth + segmentWidth > available) flush();
        line += segment;
        lineWidth += segmentWidth;
      }
    }
    if (line) flush();
  };

  const link = (item: JsonObject, kind: "MATCHED" | "RELATED") => {
    const scanId = item["scanId"];
    if (kind === "MATCHED" || scanId !== undefined)
      lines.push(
        `                ${strong(kind + " SCAN")} ${accent(shortId(scanId))}`,
      );
    wrap(`↳ ${clean(item["title"])}`, 18);
    if (kind === "RELATED") wrap(clean(item["reason"]), 20);
  };

  const finding = (entry: JsonObject, includeReason = true): void => {
    const severity = findingSeverity(entry);
    const title = clean(entry["title"]);
    const label = severity === "INFORMATIONAL" ? "INFO" : severity;
    const badge = paint(label.padEnd(8), SEVERITY_COLORS[severity] ?? 37);
    wrap(title, 14, `    ${badge}  `);
    const before = entry["beforeOccurrenceIds"] as string[] | undefined;
    const after = entry["afterOccurrenceIds"] as string[] | undefined;
    const grouped =
      before?.length || after?.length
        ? `${separator}${before?.length ?? (entry["beforeOccurrenceId"] ? 1 : 0)} → ${after?.length ?? (entry["afterOccurrenceId"] ? 1 : 0)}`
        : "";
    const matches = entry["matches"] as JsonObject[] | undefined;
    const related = entry["related"] as JsonObject[] | undefined;
    const knownScanIds = entry["knownScanIds"] as string[] | undefined;
    const knownScans = knownScanIds?.length
      ? ` in ${shortId(knownScanIds[0])}${knownScanIds.length > 1 ? ` … ${shortId(knownScanIds[knownScanIds.length - 1])}` : ""}`
      : "";
    const knownSince =
      command === "show" && matches?.length && entry["knownSince"]
        ? `${separator}${strong(`Known since ${KNOWN_SINCE_DATE.format(new Date(clean(entry["knownSince"])))}`)}${knownScans}`
        : "";
    const location = (entry["locations"] as JsonObject[] | undefined)?.[0];
    const path =
      entry["path"] ??
      entry["locationPath"] ??
      `${location?.["path"]}${location?.["startLine"] ? `:${location["startLine"]}` : ""}`;
    lines.push(`              ${dim(clean(path))}${grouped}${knownSince}`);
    const showLinkedFindings = command !== "show" || options.showLinkedFindings;
    if (matches?.length && showLinkedFindings) {
      lines.push(`              ${accent("↔")} ${strong("LINKED FINDINGS")}`);
      for (const match of matches) link(match, "MATCHED");
    }
    if (related?.length) {
      lines.push(
        `              ${accent("↔")} ${related.length} related finding${related.length === 1 ? "" : "s"}, kept separate`,
      );
      if (showLinkedFindings) {
        for (const relation of related) link(relation, "RELATED");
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
    if (!includeReason || !reason || (matches?.length && !showLinkedFindings))
      return;
    if (matches?.length) {
      lines.push(`                ${strong("SAME ROOT CAUSE")}`);
      wrap(clean(reason), 18);
    } else wrap(`↳ ${clean(reason)}`, 14);
  };

  if (command === "list") {
    const scans = result["scans"] as JsonObject[];
    const latest = scans.find(
      (scan) => (scan["progress"] as JsonObject)["status"] === "complete",
    )?.["findingCount"];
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
      `  ${strong(clean(basename(root)))}${separator}${scans.length} ${scans.length === 1 ? "scan" : "scans"}${latest === undefined ? "" : `${separator}latest: ${clean(latest)} finding${latest === 1 ? "" : "s"}`}`,
    );
    if (!multipleRepositories && target && target !== root) wrap([target], 4);
    lines.push("");
    if (wide) {
      lines.push(
        `  ${strong("SCAN".padEnd(36))} ${strong("DATE".padEnd(10))} ${strong("MODE".padEnd(8))}${multipleRepositories ? ` ${strong("REPOSITORY".padEnd(18))}` : ""} ${strong("FINDINGS")} ${strong("STATUS")}`,
      );
    }
    for (const scan of scans) {
      const status = clean((scan["progress"] as JsonObject)["status"]);
      const statusLabel = statusBadge(status);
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
    const findings = result["findings"] as JsonObject[];
    const repository = clean(result["repository"]);
    if (options.missingRepositoryHistory) {
      lines.push(`  No saved scan for ${repository}`);
    } else {
      lines.push(
        `  ${strong(basename(repository))}${separator}${findings.length} open finding${findings.length === 1 ? "" : "s"}`,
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
    const progress = result["progress"] as JsonObject;
    const status = clean(progress["status"]);
    const field = (label: string, value: string) => {
      lines.push(`  ${strong(label)}  ${value}`);
    };
    lines.push(
      `  ${strong(clean(basename(result["targetPath"] as string)))}${separator}${clean(result["scanId"])}`,
      `  ${statusBadge(status)}${separator}${clean(result["mode"])}`,
    );
    for (const [label, time] of savedScanTimestamps(result))
      field(label.toUpperCase(), clean(time));
    const canonicalCoverage = result["coverage"] as
      | (CoverageSummary & {
          deferredCount?: number;
          deferredReview?: { reason: string; paths: string[] }[];
        })
      | undefined;
    const message = (label: string, value: string | readonly string[]) =>
      wrap(value, 11, `  ${label}  `);
    if (canonicalCoverage)
      message(strong("SCOPE"), formatCoverageScopeParts(canonicalCoverage));
    const { failureMessage, warnings } = result;
    if (failureMessage) message(paint("ERROR", 31), String(failureMessage));
    if (Array.isArray(warnings)) {
      for (const warning of warnings)
        if (typeof warning === "string") message(paint("WARNING", 33), warning);
    }
    if (result["parentScanId"])
      field("PARENT SCAN", shortId(result["parentScanId"]));
    const summary = result["severityCounts"] as JsonObject | undefined;
    if (summary) {
      const counts = Object.entries(summary)
        .filter(([, count]) => count)
        .sort(([a], [b]) => severityRank(a) - severityRank(b))
        .map(([severity, count]) => {
          const label = clean(severity).toUpperCase();
          return paint(
            `${clean(count)} ${label}`,
            SEVERITY_COLORS[label] ?? 37,
          );
        });
      lines.push(`  ${counts.join(separator)}`);
    }
    const recipe = result["recipe"] as JsonObject | undefined;
    if (recipe?.["target"])
      field("SAVED SCOPE", clean(JSON.stringify(recipe["target"])));
    if (recipe?.["deepScan"])
      field("DEEP SCAN", clean(JSON.stringify(recipe["deepScan"])));
    const config = recipe?.["config"] as JsonObject | undefined;
    if (config && Object.keys(config).length > 0) {
      const settings = Object.entries(config).map(
        ([key, value]) =>
          `${clean(key)}=${clean(typeof value === "object" ? JSON.stringify(value) : value)}`,
      );
      field("CONFIGURATION", settings.join(separator));
    }
    const { filesTotal, closedRows, worklistRows } =
      (progress["coverage"] as JsonObject | undefined) ?? {};
    if (status === "complete") {
      if (filesTotal != null) {
        const estimate =
          result["sourceFileCountEstimated"] === true ? " (estimated)" : "";
        field("SOURCE FILES", `${clean(filesTotal)} in scope${estimate}`);
      }
      if (closedRows != null && worklistRows != null) {
        field(
          "SOURCE REVIEW TASKS",
          `${clean(closedRows)} of ${clean(worklistRows)} closed`,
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
    } else {
      const parts = [];
      if (worklistRows != null)
        parts.push(`${clean(closedRows)} of ${clean(worklistRows)} reviewed`);
      if (filesTotal != null)
        parts.push(`${clean(filesTotal)} file${filesTotal === 1 ? "" : "s"}`);
      if (parts.length) field("REVIEW", parts.join(separator));
    }
    const knowledgeBase = recipe?.["knowledgeBasePaths"] as
      string[] | undefined;
    if (knowledgeBase?.length) {
      field(
        "KNOWLEDGE BASE",
        knowledgeBase.map((path) => dim(clean(path))).join(", "),
      );
    }
    if (Array.isArray(recipe?.["leadSources"])) {
      field("SCAN INPUTS", dim(recipe["leadSources"].map(clean).join(", ")));
      lines.push(`    Lead reviewer limit: ${clean(recipe["leadWorkers"])}`);
      if (recipe["onLeadResolutionFailure"] !== undefined)
        lines.push(
          `    Missing dependency source: ${clean(recipe["onLeadResolutionFailure"])}`,
        );
      if (recipe["leadsSha256"] !== undefined)
        lines.push(`    sha256:${clean(recipe["leadsSha256"])}`);
    }
    const inputs = recipe?.["scanInputs"] as JsonObject | undefined;
    if (inputs) {
      const hash = inputs["scanPromptSha256"];
      field("SCAN INSTRUCTIONS", hash ? `sha256:${clean(hash)}` : "none");
      const knowledge = inputs["knowledgeBase"] as JsonObject | null;
      if (knowledge) {
        field("KNOWLEDGE SNAPSHOT", `sha256:${clean(knowledge["sha256"])}`);
        for (const document of knowledge["documents"] as JsonObject[]) {
          lines.push(
            `    ${clean(document["name"])}  sha256:${clean(document["sha256"])}`,
          );
        }
      }
    }
    const artifacts = result["artifacts"] as JsonObject | undefined;
    if (artifacts && Object.keys(artifacts).length > 0) {
      lines.push(`  ${strong("ARTIFACTS")}`);
      const scanDirectory = result["scanDir"] as string | undefined;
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
    const findings = result["findings"] as JsonObject[];
    if (findings.length > 0) {
      const count =
        typeof result["findingCount"] === "number"
          ? result["findingCount"]
          : findings.length;
      const truncated = result["findingsTruncated"] || count > findings.length;
      lines.push("");
      field(
        "FINDINGS",
        strong(truncated ? `${findings.length} of ${count}` : String(count)),
      );
      for (const entry of findings) {
        lines.push("");
        finding(entry);
      }
    }
  } else if (command === "compare") {
    if (result["repository"]) {
      lines.push(
        `  ${strong(clean(basename(result["repository"] as string)))}`,
      );
    }
    lines.push(
      `  ${shortId(result["beforeScanId"])} → ${shortId(result["afterScanId"])}`,
    );
    const groups = Map.groupBy(result["findings"] as JsonObject[], (entry) =>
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

    for (const [status, style] of Object.entries(STATUS_STYLES)) {
      const group = groups.get(status);
      if (!group) continue;
      group.sort(
        (a, b) =>
          severityRank(findingSeverity(a)) - severityRank(findingSeverity(b)),
      );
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
    const related = result["related"] as JsonObject[] | undefined;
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
    lines.push(
      `  ${strong(clean(basename(result["repository"] as string)))}`,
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
