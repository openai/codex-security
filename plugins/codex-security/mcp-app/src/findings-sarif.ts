import { canonicalManifestBytes, isDecimalField } from "./contract-json.js";
import {
  normalizedScanRelativePath,
  explicitCandidateId,
  primaryLocation,
} from "./contract-values.js";
import type { Finding, SeverityLevel } from "./models.js";
import type { loadSealedContract } from "./sealed-contract.js";
import { compareCodePoints } from "./helpers/json.js";
import { sarifSourceHashes } from "./sarif-source.js";
import { asRecord, isRecord } from "./record.js";
import { evidenceRows, snippets } from "./finding-evidence.js";
import { leadReviewWarning } from "./report-leads";
import { findingSummary, sarifLeads } from "./lead-citations.js";

const severityDefaults: Record<
  SeverityLevel,
  { level: string; score: number }
> = {
  critical: { level: "error", score: 9.5 },
  high: { level: "error", score: 8 },
  medium: { level: "warning", score: 5 },
  low: { level: "note", score: 2 },
  informational: { level: "note", score: 0 },
};
const acronyms = new Set(
  "api csrf html http id rce sql ssrf url xml xss".split(" "),
);

function label(text: string) {
  const words = text.split(/[-_./\p{White_Space}\u001c-\u001f]+/u);
  return words
    .filter(Boolean)
    .map((word) =>
      acronyms.has(word.toLowerCase()) ? word.toUpperCase() : word,
    )
    .join(" ")
    .replace(/^./u, (first) => first.toUpperCase());
}

function sortedUnique(values: Iterable<string>) {
  return [...new Set(values)].sort(compareCodePoints);
}

function ruleScore(findings: Finding[]) {
  // GitHub uses one numeric score string for all findings of a rule.
  let max = 0;
  for (const { severity } of findings) {
    const score = severity.score ?? severityDefaults[severity.level].score;
    max = Math.max(max, score);
  }
  return max > 0 ? String(max) : undefined;
}

function rule(id: string, findings: Finding[]) {
  const name = id.split(".").map(label).join(": ");
  const categories = sortedUnique(findings.map((f) => f.taxonomy.category));
  const cwes = sortedUnique(findings.flatMap((f) => f.taxonomy.cwe));
  const tags = ["security", ...categories];
  for (const cwe of cwes) {
    const digits = /^CWE-0*([1-9][0-9]*)$/i.exec(cwe)?.[1];
    if (digits) tags.push("external/cwe/cwe-" + digits.padStart(3, "0"));
  }
  let description = `${name}. Categories: ${categories.map(label).join(", ")}.`;
  if (cwes.length) description += ` Weaknesses: ${cwes.join(", ")}.`;
  const remediation = sortedUnique(findings.map((f) => f.remediation)).join(
    "\n\n",
  );
  return {
    id,
    name,
    shortDescription: { text: name },
    fullDescription: { text: description },
    help: {
      text: `${description}\n\nRemediation:\n\n${remediation}`,
      markdown: `${description}\n\n## Remediation\n\n${remediation}`,
    },
    properties: {
      tags: sortedUnique(tags),
      "security-severity": ruleScore(findings),
    },
  };
}

function message(finding: Finding) {
  const { title, severity, taxonomy, remediation } = finding;
  const parts = [
    title,
    findingSummary(finding),
    "Severity: " + severity.level,
    "Category: " + label(taxonomy.category),
  ];
  if (taxonomy.cwe.length) parts.push("Weaknesses: " + taxonomy.cwe.join(", "));
  parts.push("Remediation:\n" + remediation);
  for (const [heading, items] of [
    ["Remediation tests", finding.remediationTests],
    ["Preventive controls", finding.preventiveControls],
  ] as const) {
    if (items?.length) parts.push(heading + ":\n- " + items.join("\n- "));
  }
  return { text: parts.join("\n\n") };
}

function* locationEvidence(finding: Finding) {
  // Canonical evidence wins over a historical entry with the same ID.
  // Historical entries can supply coordinates even without a snippet.
  const seen = new Set<string>();
  for (const row of evidenceRows(finding)) {
    const id = row["id"];
    if (typeof id !== "string" || !id || seen.has(id)) continue;
    seen.add(id);
    yield row;
  }
  for (const section of [finding.rootCause, finding.root_cause]) {
    if (isRecord(section)) yield* snippets(section);
  }
}

function locations(finding: Finding) {
  const seen = new Set<string>();
  const locations = [];
  function lineNumber(
    row: Record<string, unknown>,
    key: "startLine" | "endLine",
  ) {
    const value = row[key];
    return typeof value === "number" &&
      Number.isInteger(value) &&
      !isDecimalField(row, key)
      ? value
      : undefined;
  }
  function location(
    row: Record<string, unknown>,
    role?: string,
    originalPath?: string,
  ) {
    const path =
      typeof row["path"] === "string" &&
      normalizedScanRelativePath(row["path"]);
    if (!path) return;
    const startLine = lineNumber(row, "startLine");
    if (startLine === undefined || startLine < 1) return;
    const end = lineNumber(row, "endLine");
    const endLine = end !== undefined && end >= startLine ? end : startLine;
    const key = `${startLine}:${endLine}:${path}`;
    if (seen.has(key)) return;
    seen.add(key);
    // RFC 3986 path quoting, keeping slashes but escaping reserved characters.
    const uri = (originalPath ?? path)
      .split("/")
      .map(encodeURIComponent)
      .join("/")
      .replace(
        /[!'()*]/gu,
        (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase(),
      );
    return {
      physicalLocation: {
        artifactLocation: { uri },
        region: { startLine, endLine },
      },
      message: role ? { text: role } : undefined,
    };
  }
  // Preserve the original spelling of direct locations but deduplicate
  // equivalent paths. Put the root control first when present.
  for (const row of [primaryLocation(finding), ...finding.locations]) {
    const item = location(row, row.role, row.path);
    if (item) locations.push(item);
  }
  for (const evidence of locationEvidence(finding)) {
    const nested = asRecord(evidence["location"]) ?? evidence;
    // Historical rows with an empty nested path use the outer coordinates.
    // Treat empty arrays and objects as absent.
    const path = nested["path"];
    const row =
      path && (typeof path !== "object" || Object.keys(path).length)
        ? nested
        : evidence;
    const id = evidence["id"];
    const item = location(
      row,
      typeof id === "string" && id ? "evidence:" + id : "evidence",
    );
    if (item) locations.push(item);
  }
  return locations;
}

function result(
  finding: Finding,
  ruleIndex: number,
  primaryLocationLineHash?: string,
) {
  // Imported rules describe individual results. The stored rule ID and
  // fingerprints still identify the existing alert.
  const sourceRuleId =
    finding.provenance?.source === "json_import"
      ? asRecord(finding.extensions?.["import"])?.["sourceRuleId"]
      : undefined;
  return {
    ruleId: finding.ruleId,
    ruleIndex,
    level: severityDefaults[finding.severity.level].level,
    message: message(finding),
    locations: locations(finding),
    partialFingerprints: {
      "codexSecurity/v1": finding.fingerprints.primary,
      primaryLocationLineHash,
    },
    properties: {
      category: finding.taxonomy.category,
      confidence: finding.confidence.level,
      findingId: finding.findingId,
      occurrenceId: finding.occurrenceId,
      severity: finding.severity.level,
      candidateId: explicitCandidateId(finding),
      leads: sarifLeads(finding),
      sourceRuleId: typeof sourceRuleId === "string" ? sourceRuleId : undefined,
    },
  };
}

export async function findingsSarif(
  {
    contract: { manifest, findings, mode },
    coverage,
  }: Awaited<ReturnType<typeof loadSealedContract>>,
  savedDeferredCount?: number,
  sourceRoot?: Buffer,
  signal?: AbortSignal,
): Promise<Buffer> {
  const lineHashes = sourceRoot
    ? await sarifSourceHashes(
        sourceRoot,
        findings.findings.map(primaryLocation),
        signal,
      )
    : undefined;
  const { scan } = manifest;
  const { target } = scan;
  const ordered = [...findings.findings].sort((a, b) =>
    a.occurrenceId < b.occurrenceId
      ? -1
      : a.occurrenceId > b.occurrenceId
        ? 1
        : 0,
  );
  const groups = Map.groupBy(ordered, (finding) => finding.ruleId);
  const ids = [...groups.keys()].sort();
  const indexes = new Map(ids.map((id, index) => [id, index]));
  const revision =
    target.kind === "git_revision"
      ? target.revision
      : target.kind === "git_diff" &&
          (mode === "commit" || mode === "branch_diff")
        ? target.headRevision
        : undefined;

  const executionSuccessful = scan.status === "completed";
  const messages = (coverage?.deferred ?? []).map((item) => item.reason);
  // Legacy external coverage already lists each deferred reason.
  const count = scan.coverageRef
    ? 0
    : (scan.review?.deferredCount ?? savedDeferredCount);
  if (count) messages.push(`Deferred review items: ${count}`);
  const warnings = new Set(scan.warnings);
  if (!executionSuccessful || scan.scope.runtimeStatus === "imported")
    for (const limitation of scan.scope.limitations ?? [])
      warnings.add(limitation);
  const incomplete = leadReviewWarning(scan);
  if (incomplete) warnings.add(incomplete);
  for (const message of messages) warnings.delete(message);
  for (const warning of warnings) messages.push(warning);

  const run = {
    tool: {
      driver: {
        name: "Codex Security",
        version: scan.producer.version,
        rules: ids.map((id) => rule(id, groups.get(id)!)),
      },
    },
    results: ordered.map((f) =>
      result(f, indexes.get(f.ruleId)!, lineHashes?.get(primaryLocation(f))),
    ),
    properties: {
      codexSecuritySchemaVersion: manifest.schemaVersion,
      codexSecurityScanId: scan.id,
      codexSecurityTargetKind: target.kind,
    },
    versionControlProvenance:
      target.remote && revision
        ? [{ repositoryUri: target.remote, revisionId: revision }]
        : undefined,
    invocations:
      !executionSuccessful || messages.length
        ? [
            {
              executionSuccessful,
              toolExecutionNotifications: messages.map((text) => ({
                level: "warning",
                message: { text },
              })),
            },
          ]
        : undefined,
  };
  const report = {
    $schema:
      "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [run],
  };
  return canonicalManifestBytes(report);
}
