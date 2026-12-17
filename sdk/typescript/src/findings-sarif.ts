/* Generated from plugin findings-sarif.ts. Run `pnpm generate:models`. */
import { canonicalManifestBytes } from "./contract-json.js";
import {
  hasRequiredFindingText,
  normalizedScanRelativePath,
  explicitCandidateId,
  primaryLocation,
} from "./contract-values.js";
import type {
  Finding,
  FindingLocation,
  SeverityLevel,
  FindingsDocument,
  ScanManifest,
} from "./models.js";
import { asRecord, isRecord } from "./record.js";
import { findingSummary, sarifLeads } from "./lead-citations.js";

type DecimalFields = ReadonlyMap<object, ReadonlySet<string>>;
interface SealedFindingsExport {
  manifest: ScanManifest;
  findings: FindingsDocument;
  mode: string;
  decimalFields: DecimalFields;
  deferredCount: number | undefined;
  deferredReasons: string[];
}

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

// Python sorts Unicode code points. Comparing UTF-8 preserves this order
// even when non-BMP characters occur in category or remediation text.
function sortedUnique(values: Iterable<string>) {
  return [...new Set(values)].sort((left, right) =>
    Buffer.compare(Buffer.from(left), Buffer.from(right)),
  );
}

function ruleScore(findings: Finding[], decimalFields: DecimalFields) {
  // GitHub scores each shared rule. Python's max retains the first tied
  // score, including its integer/float distinction (8 versus 8.0).
  let max = 0;
  let decimal = false;
  for (const { severity } of findings) {
    const score = severity.score ?? severityDefaults[severity.level].score;
    if (score <= max) continue;
    max = score;
    decimal =
      severity.score === undefined ||
      decimalFields.get(severity)?.has("score") === true;
  }
  if (max === 0) return undefined;
  if (max < 1e-4) return max.toExponential().replace(/e-(\d)$/u, "e-0$1");
  return decimal && Number.isInteger(max) ? max.toFixed(1) : String(max);
}

function rule(id: string, findings: Finding[], decimalFields: DecimalFields) {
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
      "security-severity": ruleScore(findings, decimalFields),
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

function* codeEvidence(section: Record<string, unknown>) {
  for (const rows of [section["codeEvidence"], section["code_evidence"]]) {
    if (Array.isArray(rows))
      for (const row of rows) if (isRecord(row)) yield row;
  }
}

function* evidenceRows(finding: Finding) {
  // Canonical evidence wins over a historical entry with the same ID.
  // Historical entries can supply coordinates even without a snippet.
  const seen = new Set<string>();
  for (const row of codeEvidence(finding)) {
    const id = row["id"];
    if (typeof id !== "string" || !id || seen.has(id)) continue;
    seen.add(id);
    yield row;
  }
  for (const section of [finding.rootCause, finding.root_cause]) {
    if (!isRecord(section)) continue;
    for (const row of codeEvidence(section)) {
      if (
        typeof row["code"] === "string" &&
        hasRequiredFindingText(row["code"])
      )
        yield row;
    }
  }
}

function locations(finding: Finding, decimalFields: DecimalFields) {
  const seen = new Set<string>();
  const locations = [];
  function lineNumber(
    row: Record<string, unknown>,
    key: "startLine" | "endLine",
  ) {
    const value = row[key];
    return typeof value === "number" &&
      Number.isInteger(value) &&
      !decimalFields.get(row)?.has(key)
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
  for (const evidence of evidenceRows(finding)) {
    const nested = asRecord(evidence["location"]) ?? evidence;
    // Historical rows with an empty nested path use the outer coordinates.
    // Python treats empty arrays and objects as absent as well.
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
  decimalFields: DecimalFields,
  primaryLocationLineHash?: string,
) {
  return {
    ruleId: finding.ruleId,
    ruleIndex,
    level: severityDefaults[finding.severity.level].level,
    message: message(finding),
    locations: locations(finding, decimalFields),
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
    },
  };
}

/** Project a validated, sealed scan without reading anything from its target. */
export function findingsSarif(
  {
    manifest,
    findings,
    mode,
    decimalFields,
    deferredReasons,
    deferredCount,
  }: SealedFindingsExport,
  savedDeferredCount?: number,
  lineHashes?: ReadonlyMap<FindingLocation, string>,
): Buffer {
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
  const messages = [...deferredReasons];
  const count = deferredCount ?? savedDeferredCount;
  if (count) messages.push(`Deferred review items: ${count}`);
  const warnings = new Set(scan.warnings);
  if (!executionSuccessful)
    for (const limitation of scan.scope.limitations ?? [])
      warnings.add(limitation);
  for (const message of messages) warnings.delete(message);
  for (const warning of warnings) messages.push(warning);

  const run = {
    tool: {
      driver: {
        name: "Codex Security",
        version: scan.producer.version,
        rules: ids.map((id) => rule(id, groups.get(id)!, decimalFields)),
      },
    },
    results: ordered.map((f) =>
      result(
        f,
        indexes.get(f.ruleId)!,
        decimalFields,
        lineHashes?.get(primaryLocation(f)),
      ),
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
