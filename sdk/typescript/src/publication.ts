import { findingEntry } from "./value.js";
import { isGitHubCloudHost } from "./git-remote.js";
import { isRecord } from "./record.js";
import {
  loadContractWithScanDirectory,
  type LoadedContract,
} from "./contract.js";
import type {
  Finding,
  FindingCodeEvidence,
  FindingLocation,
  ScanTargetRecord,
  SeverityLevel,
} from "./models.js";
import { bundledPluginRoot } from "./runtime.js";
import { contractHelper } from "./bundled-plugin.js";
import { CodexSecurityError } from "./errors.js";
import {
  severityClassificationSchema,
  validateSeverityClassification,
  type SeverityClassification,
  type SeverityAssessment,
} from "./classify-severity.js";
import {
  readScanSeverityClassification,
  selectClassificationFindings,
  type ScanSeverityClassification,
} from "./classify-scan-severity.js";

/** Only a preview includes the complete local findings. The destination owns ID semantics. */
export type PublicationDelivery =
  { dryRun: true; findings: Finding[] } | { dryRun?: never; findings?: never };

export interface LinearPublicationDestination {
  type: "linear";
  teamId: string;
  projectId?: string;
}

export interface PrepareScanPublicationOptions {
  destination: "linear";
  teamId: string;
  projectId?: string;
  uploadedAt?: string;
  environment?: NodeJS.ProcessEnv;
  signal?: AbortSignal;
  expectedScanId?: string;
  /** Publish only these finding IDs from the supplied scan. Use scanRepresentativeFindingIds from saved-scan dedupe. */
  findingIds?: readonly string[];
  /** Use this assessment; otherwise use the scan's saved classification when present. */
  classification?: SeverityClassification | ScanSeverityClassification;
}

export interface PreparedPublicationIssue {
  findingId: string;
  occurrenceId: string;
  title: string;
  description: string;
  priority?: 1 | 2 | 3 | 4;
}

export interface PreparedScanPublication {
  scanId: string;
  scanDirectory: string;
  destination: LinearPublicationDestination;
  issues: PreparedPublicationIssue[];
}

function linearPublicationArguments(
  { teamId, projectId }: LinearPublicationDestination,
  { title, description, priority }: PreparedPublicationIssue,
) {
  return {
    team: teamId,
    ...(projectId === undefined ? {} : { project: projectId }),
    title,
    description,
    ...(priority === undefined ? {} : { priority }),
  };
}

export type PlannedLinearIssue = ReturnType<typeof planLinearIssues>[number];

export function planLinearIssues({
  destination,
  issues,
}: PreparedScanPublication) {
  return issues.map((issue) => ({
    findingId: issue.findingId,
    occurrenceId: issue.occurrenceId,
    arguments: linearPublicationArguments(destination, issue),
  }));
}

const LINEAR_PRIORITIES = {
  critical: 1,
  high: 2,
  medium: 3,
  low: 4,
  informational: undefined,
} as const satisfies Record<
  SeverityLevel,
  PreparedPublicationIssue["priority"]
>;

export async function prepareScanPublication(
  scanDirectory: string,
  options: PrepareScanPublicationOptions,
): Promise<PreparedScanPublication> {
  const { contract, scanDirectory: canonicalScanDirectory } =
    await loadContractWithScanDirectory(scanDirectory, {
      pluginRoot: await bundledPluginRoot(),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
      expectedScanId: options.expectedScanId,
    });
  const { chainMarkdown, pathText } = await contractHelper();
  const uploadedAt = options.uploadedAt ?? new Date().toISOString();
  const scanId = contract.manifest.scan.id;
  let classification: SeverityClassification | undefined;
  if (options.classification !== undefined) {
    const {
      scanId: assessedScanId,
      ...assessment
    }: Partial<ScanSeverityClassification> = options.classification;
    if (assessedScanId !== undefined && assessedScanId !== scanId) {
      throw new CodexSecurityError(
        "Severity classification belongs to a different scan.",
      );
    }
    classification = validateSeverityClassification(
      severityClassificationSchema.parse(assessment),
      contract.findings.findings,
    );
  } else {
    classification = await readScanSeverityClassification(
      canonicalScanDirectory,
      scanId,
      contract.findings.findings,
      options.signal,
      options.environment,
    );
  }
  const assessments = new Map(classification?.assessments.map(findingEntry));
  const selected = selectClassificationFindings(
    contract.findings.findings,
    options.findingIds ??
      classification?.assessments.map(({ findingId }) => findingId),
  );
  if (
    classification &&
    selected.some(({ findingId }) => !assessments.has(findingId))
  ) {
    throw new CodexSecurityError(
      "Selected findings are missing from the severity classification. Classify the selection before publishing.",
    );
  }

  return {
    scanId,
    scanDirectory: canonicalScanDirectory,
    destination: {
      type: options.destination,
      teamId: options.teamId,
      ...(options.projectId === undefined
        ? {}
        : { projectId: options.projectId }),
    },
    issues: selected.flatMap((finding) => {
      const assessment = assessments.get(finding.findingId);
      if (assessment?.decision === "excluded") return [];
      const level = assessment?.level ?? finding.severity.level;
      const priority = LINEAR_PRIORITIES[level];
      return {
        findingId: finding.findingId,
        occurrenceId: finding.occurrenceId,
        title: `[Codex Security][${level.toUpperCase()}] ${finding.title}`,
        description: renderFindingDescription(
          contract,
          finding,
          uploadedAt,
          chainMarkdown(finding),
          pathText,
          assessment,
        ),
        ...(priority === undefined ? {} : { priority }),
      };
    }),
  };
}

function renderFindingDescription(
  contract: LoadedContract,
  finding: Finding,
  uploadedAt: string,
  chains: string,
  pathText: (path: string) => string,
  assessment?: SeverityAssessment,
): string {
  const { scan } = contract.manifest;
  const lines = ["## Summary", "", finding.summary];
  if (chains) lines.push("", "## Attack chains", "", chains);
  if (assessment?.source === "rubric") {
    lines.push(
      "",
      "",
      "## Severity classification",
      "",
      `**Assessed severity:** ${assessment.level}`,
      `**Rubric label:** ${assessment.rubricLabel}`,
      "",
      assessment.rationale,
    );
    if (assessment.confidence !== null)
      lines.push("", `**Classification confidence:** ${assessment.confidence}`);
    if (assessment.reviewTrigger !== null)
      lines.push("", `**Review trigger:** ${assessment.reviewTrigger}`);
  }

  if (finding.attackPath?.summary !== undefined) {
    lines.push("", "## Reproduction summary", "", finding.attackPath.summary);
  }

  const rootCause = publicationRootCause(finding);
  if (typeof rootCause === "string") {
    lines.push("", "## Root cause", "", rootCause);
  } else if (
    rootCause !== undefined &&
    (rootCause.summary !== undefined || rootCause.code !== undefined)
  ) {
    lines.push("", "## Root cause");
    if (rootCause.summary !== undefined) lines.push("", rootCause.summary);
    if (rootCause.code !== undefined) {
      lines.push("", fencedCode(rootCause.code, rootCause.language));
    }
  }

  lines.push("", "## Remediation", "", finding.remediation);

  const validation = finding.validation;
  const limits = [
    ...new Set([
      ...(validation?.limitations ?? []),
      ...(validation?.counterEvidence ?? []),
      ...(finding.attackPath?.limitations ?? []),
    ]),
  ];
  if (validation?.summary || validation?.method || limits.length > 0) {
    lines.push("", "## Validation", "");
    if (validation?.summary) lines.push(validation.summary, "");
    if (validation?.method) lines.push(`**Method:** ${validation.method}`, "");
    lines.push(...limits.map((limit) => `- ${limit}`));
  }

  const codeEvidence = publicationCodeEvidence(finding);
  if (codeEvidence.length > 0) {
    lines.push("", "## Source-code evidence");
    for (const [index, evidence] of codeEvidence.entries()) {
      lines.push("", ...renderCodeEvidence(scan.target, evidence, index));
    }
  }

  const { inBlock } = formatProse(lines);
  const displayPath = inBlock ? (value: string) => value : pathText;
  lines.push(
    "",
    "---",
    "",
    "## Codex Security finding",
    "",
    `**Scan ID:** ${scan.id}`,
    `**Finding ID:** ${finding.findingId}`,
    `**Occurrence ID:** ${finding.occurrenceId}`,
    `**Fingerprint:** ${finding.fingerprints.primary}`,
    `**Severity:** ${finding.severity.level.toUpperCase()}`,
    `**Confidence:** ${finding.confidence.level.toUpperCase()}`,
    ...field("CWE", finding.taxonomy.cwe),
    "",
    "## Scanned code",
    "",
    `**Repository:** ${displayPath(scan.target.displayName)}`,
    ...field("Remote", scan.target.remote),
    ...field(
      scan.target.kind === "git_revision" ? "Revision" : "Base revision",
      scan.target.revision,
    ),
    ...field("Diff base revision", scan.target.baseRevision),
    ...field("Diff head revision", scan.target.headRevision),
    ...field("Snapshot digest", scan.target.snapshotDigest),
    `**Scanned scope:** ${scan.scope.includePaths.map(displayPath).join(", ") || "entire repository"}`,
    ...field("Excluded scope", scan.scope.excludePaths.map(displayPath)),
    `**Scan mode:** ${scanMode(contract.mode)}`,
    `**Started:** ${scan.startedAt}`,
    `**Completed:** ${scan.completedAt}`,
    `**Uploaded:** ${uploadedAt}`,
    "",
    "### Affected locations",
    "",
    ...finding.locations.map((location) =>
      renderLocation(scan.target, location),
    ),
  );
  return `${lines.join("\n")}\n`;
}

// Fields share one Markdown document. A fence can start in a field with
// no identifiers and extend through the remediation or even the metadata.
function formatProse(fields: string[]) {
  let fence = "";
  for (const [index, field] of fields.entries()) {
    if (!fence) fields[index] = escapeProse(field);
    for (const line of field.split(/\r\n?|\n/u)) {
      const [, marker, info = ""] =
        /^ {0,3}(`{3,}|~{3,})(.*)/su.exec(line) ?? [];
      if (fence) {
        if (marker?.startsWith(fence) && /^[ \t]*$/u.test(info)) fence = "";
      } else if (marker && (marker[0] === "~" || !info.includes("`"))) {
        fence = marker;
      } else if (
        /```|~~~|^ {0,3}<(?:pre\b|script\b|style\b|textarea\b|[!?])/iu.test(
          line,
        )
      ) {
        // Don't guess where nested fences or raw HTML end.
        return { inBlock: true };
      }
    }
  }
  return { inBlock: Boolean(fence) };
}

function escapeProse(field: string): string {
  if (!field.includes("_")) return field;
  const lines = field.split(/(?<=[\r\n])/u);
  for (const [index, line] of lines.entries()) {
    // Set aside simple code spans and links. Other markup can extend
    // across lines, so leave the rest of this field untouched.
    if (/``|~~~|\\`|[<|]/u.test(line)) break;
    const parts = line.split(
      /(`[^`]+`|\[[^\[\]`]*\](?:\([^`()]*\)|(?![(:]))|(?::\/\/|www\.)[^\s`]*)/iu,
    );
    const indented = /^[\s>]| {4}|\t/u.test(line);
    for (let i = 0; i < parts.length; i += 2) {
      const prose = parts[i]!;
      if (/[\[`]/u.test(prose)) return lines.join("");
      if (!indented) parts[i] = prose.replace(/\S+/gu, escapeIdentifier);
    }
    lines[index] = parts.join("");
  }
  return lines.join("");
}

function escapeIdentifier(word: string): string {
  if (word.includes("@")) return word;
  // Prefer italics for _word_ unless it is a path or member name.
  return word.replace(
    /(?<![\\\p{L}\p{N}_])(__|(?<=[./])_)[\p{L}\p{N}][\p{L}\p{N}_]*\1(?![\p{L}\p{N}_])/gu,
    (name) => name.replaceAll("_", "\\_"),
  );
}

function field(label: string, value: string | readonly string[] | undefined) {
  if (value === undefined || (typeof value !== "string" && !value.length))
    return [];
  const text = typeof value === "string" ? value : value.join(", ");
  return [`**${label}:** ${text}`];
}

function scanMode(mode: LoadedContract["mode"]): string {
  if (mode === "deep_repository") return "deep";
  if (mode === "repository") return "standard";
  return mode;
}

function renderLocation(
  target: ScanTargetRecord,
  location: FindingLocation,
): string {
  const label = `${location.path}:${lineRange(location)}`;
  return locationBullet(
    location.role,
    label,
    immutableSourceUrl(target, location),
  );
}

function lineRange({ startLine, endLine }: FindingLocation, prefix = "") {
  const start = `${prefix}${startLine}`;
  return endLine === undefined || endLine === startLine
    ? start
    : `${start}-${prefix}${endLine}`;
}

function locationBullet(role: string | undefined, label: string, url?: string) {
  const words = (role ?? "Location").replaceAll("_", " ");
  const title = words.slice(0, 1).toUpperCase() + words.slice(1);
  const text = inlineCode(label);
  return `- **${title}:** ${url === undefined ? text : `[${text}](${url})`}`;
}

function renderCodeEvidence(
  target: ScanTargetRecord,
  evidence: PublicationCodeEvidence,
  index: number,
): string[] {
  const lines = [`### ${evidence.label ?? `Code evidence ${index + 1}`}`, ""];
  const { path, startLine, role } = evidence;
  const location = evidence["location"];
  if (typeof location === "string")
    lines.push(locationBullet(role, location), "");
  else if (path !== undefined) {
    lines.push(
      startLine === undefined
        ? locationBullet(role, path)
        : renderLocation(target, { ...evidence, path, startLine }),
      "",
    );
  }
  lines.push(fencedCode(evidence.code, evidence.language));
  if (evidence.explanation !== undefined) lines.push("", evidence.explanation);
  return lines;
}

function publicationRootCause(finding: Finding) {
  const canonical = finding.rootCause;
  const legacy = finding.root_cause;
  if (canonical === undefined) return legacy ?? undefined;
  if (legacy === undefined || legacy === null) return canonical;
  const details: Array<{ summary?: string; code?: string; language?: string }> =
    [canonical, legacy].map((detail) =>
      typeof detail === "string" ? { summary: detail } : detail,
    );
  const summary = details.find((detail) => detail.summary?.trim())?.summary;
  const code = details.find((detail) => detail.code?.trim())?.code;
  const language = details.find(
    (detail) => detail.code === code && detail.language?.trim(),
  )?.language;
  return summary === undefined && code === undefined
    ? undefined
    : { summary, code, language };
}

type PublicationCodeEvidence = Partial<FindingCodeEvidence> &
  Pick<FindingCodeEvidence, "code">;

function publicationCodeEvidence(finding: Finding): PublicationCodeEvidence[] {
  const evidence: PublicationCodeEvidence[] = (finding.codeEvidence ?? []).map(
    (item) =>
      typeof item["location"] === "string" || isRecord(item["location"])
        ? publicationEvidenceEntry(item, item.code)
        : item,
  );
  const ids = new Set(
    evidence.filter((item) => item.code.trim()).map((item) => item.id),
  );
  for (const item of finding.code_evidence ?? []) {
    if (ids.has(item.id)) continue;
    if (item.code.trim()) ids.add(item.id);
    evidence.push(publicationEvidenceEntry(item, item.code));
  }
  const snippets = new Set(
    evidence.map((item) => JSON.stringify([item.id ?? "", item.code])),
  );
  const attackPath = finding.attackPath;
  for (const section of [
    finding.rootCause,
    finding.root_cause,
    finding.validation,
    attackPath,
    attackPath?.dataFlow,
    attackPath?.["dataflow"],
    attackPath?.data_flow,
    attackPath?.reachability,
  ]) {
    if (!isRecord(section)) continue;
    for (const key of ["codeEvidence", "code_evidence"]) {
      const embedded = section[key];
      if (!Array.isArray(embedded)) continue;
      for (const item of embedded) {
        if (!isRecord(item)) continue;
        const code = item["code"];
        if (typeof code !== "string" || !code.trim()) continue;
        const identity = JSON.stringify([item["id"] ?? "", code]);
        if (snippets.has(identity)) continue;
        snippets.add(identity);
        evidence.push(publicationEvidenceEntry(item, code));
      }
    }
  }
  return evidence;
}

function publicationEvidenceEntry(
  item: Record<string, unknown>,
  code: string,
): PublicationCodeEvidence {
  const entry: PublicationCodeEvidence = { code };
  for (const key of [
    "id",
    "label",
    "language",
    "role",
    "explanation",
  ] as const) {
    const value = item[key];
    if (typeof value === "string" && value.length > 0) entry[key] = value;
  }
  if (typeof item["location"] === "string") {
    const label = item["location"].trim().replace(/\s+/g, " ");
    if (label) entry["location"] = label;
    return entry;
  }
  const location = isRecord(item["location"]) ? item["location"] : item;
  const path = location["path"];
  if (typeof path === "string" && path.length > 0) entry.path = path;
  const start = location["startLine"];
  if (typeof start === "number" && Number.isInteger(start) && start > 0) {
    entry.startLine = start;
    const end = location["endLine"];
    if (typeof end === "number" && Number.isInteger(end) && end >= start)
      entry.endLine = end;
  }
  return entry;
}

function codeFence(text: string, minimum: number) {
  let length = minimum;
  for (const [run] of text.matchAll(/`+/g))
    length = Math.max(length, run.length + 1);
  return "`".repeat(length);
}

function inlineCode(label: string): string {
  const fence = codeFence(label, 1);
  const padding = label.startsWith("`") || label.endsWith("`") ? " " : "";
  return `${fence}${padding}${label}${padding}${fence}`;
}

function fencedCode(code: string, language?: string): string {
  const fence = codeFence(code, 3);
  const tag =
    language !== undefined && /^[A-Za-z0-9_+.-]+$/.test(language)
      ? language
      : "";
  return `${fence}${tag}\n${code}\n${fence}`;
}

function immutableSourceUrl(
  target: ScanTargetRecord,
  location: FindingLocation,
): string | undefined {
  if (
    target.kind !== "git_revision" ||
    target.remote === undefined ||
    target.revision === undefined ||
    !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(target.revision) ||
    !isSafeRepositoryPath(location.path)
  ) {
    return undefined;
  }

  let remote: URL;
  try {
    remote = new URL(target.remote);
  } catch {
    return undefined;
  }
  if (remote.protocol !== "https:" || !isGitHubCloudHost(remote.hostname)) {
    return undefined;
  }

  const repository = remote.pathname
    .replace(/\.git\/?$/, "")
    .replace(/\/$/, "");
  const segments = location.path.split("/");
  const path = segments.map(encodeURIComponent).join("/");
  remote.pathname = `${repository}/blob/${target.revision}/${path}`;
  // GitHub renders Markdown previews without source line anchors.
  const markdownPath =
    /\.(?:md|markdown|mdown|mdwn|mkd|mkdn|mkdown|mdx|litcoffee|livemd|ronn|scd|workbook)$/i;
  if (markdownPath.test(location.path) || segments.at(-1) === "contents.lr") {
    remote.search = "plain=1";
  }
  remote.hash = lineRange(location, "L");
  return remote.toString();
}

function isSafeRepositoryPath(path: string): boolean {
  if (
    path.includes("\\") ||
    /^[A-Za-z]:/.test(path) ||
    /[\u0000-\u001f\u007f]/.test(path)
  ) {
    return false;
  }

  return path
    .split("/")
    .every(
      (segment) =>
        segment.length > 0 &&
        segment !== "." &&
        segment !== ".." &&
        !/%(?:2e|2f|5c)/i.test(segment),
    );
}
