import { isUtf8 } from "node:buffer";
import { EOL } from "node:os";
import { hasRequiredFindingText } from "./contract-values.js";
import { CodexSecurityError } from "./errors.js";
import type { Finding, FindingLocation } from "./models.js";

export function primaryLocation(finding: Finding): FindingLocation {
  return (
    finding.locations.find((entry) => entry.role === "root_control") ??
    finding.locations[0]!
  );
}

function hasIdentity(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

function hasText(value: unknown): value is string {
  return typeof value === "string" && hasRequiredFindingText(value);
}

function explicitCandidateIds(finding: Finding) {
  return [finding.provenance["candidateId"], finding.extensions?.candidateId];
}

export function explicitCandidateId(finding: Finding): string | undefined {
  return explicitCandidateIds(finding).find(hasIdentity);
}

function csvCandidateId(finding: Finding): string {
  const values = [
    ...explicitCandidateIds(finding),
    finding.extensions?.reportId,
    finding.extensions?.ledgerRowId,
  ];
  // Identity selection uses ECMAScript whitespace. CSV also retains literal
  // metadata such as FEFF when none of the fields identifies a candidate.
  return values.find(hasIdentity) ?? values.find(hasText) ?? "";
}

// Match the producer's str.lstrip(), including its extra C0 separators.
const ESCAPED_CELL =
  /^(?:['\t\r\n]|[\p{White_Space}\u001c-\u001f]*[=+\-@＝＋－＠])/u;

function csvCell(value: string): string {
  return ESCAPED_CELL.test(value) ? "'" + value : value;
}

export function decodeExportedCsvCell(value: string): string {
  return value.startsWith("'") && ESCAPED_CELL.test(value.slice(1))
    ? value.slice(1)
    : value;
}

function row(fields: string[]): string {
  return (
    fields
      .map((value) =>
        /[,"\r\n]/u.test(value)
          ? '"' + value.replaceAll('"', '""') + '"'
          : value,
      )
      .join(",") + "\r\n"
  );
}

export function renderFindingsCsv(
  findings: readonly Finding[],
  mode: string,
): Buffer {
  const deep =
    mode === "deep_repository" ||
    (mode === "scoped_path" &&
      findings.some(
        ({ extensions }) =>
          hasText(extensions?.candidateId) || hasText(extensions?.reportId),
      ));
  const lines = [
    row([
      "occurrence_id",
      "finding_id",
      ...(deep ? ["candidate_id"] : []),
      "title",
      "summary",
      "severity",
      "confidence",
      "status",
      "close_reason",
      "note",
      "remediation",
      "path",
      "start_line",
      "end_line",
    ]),
  ];
  for (const finding of findings) {
    const { path, startLine, endLine = startLine } = primaryLocation(finding);
    lines.push(
      row(
        [
          finding.occurrenceId,
          finding.findingId,
          ...(deep ? [csvCandidateId(finding)] : []),
          finding.title,
          finding.summary,
          finding.severity.level,
          finding.confidence.level,
          "open",
          "",
          "",
          finding.remediation,
          path,
          String(startLine),
          String(endLine),
        ].map(csvCell),
      ),
    );
  }
  return Buffer.from(lines.join(""));
}

const APP_FIELDS = {
  Application: 255,
  "Requested by": 151,
  "Purpose of application": 4000,
  "Types of sensitive data": 40,
  "List of compliance programs": 4000,
  "Technology stack details": 4000,
  "Application team": 100,
  "URLs to test": 4000,
  "Assigned to": 151,
  "Assignment group": 151,
};
const FINDING_FIELDS = [
  "Risk rating",
  "CWE category",
  "Vulnerability ID",
  "Steps to reproduce",
  "Technical details",
];

// Python's csv.field_size_limit and AVIT limits count Unicode code points.
function tooLong(value: string, limit: number): boolean {
  return (
    value.length > limit &&
    (value.length > limit * 2 || [...value].length > limit)
  );
}

// A quote opens a quoted cell only at its start. The strict reader allows
// mixed record endings but rejects even whitespace after the closing quote.
function* templateRows(source: string, path: string): Generator<string[]> {
  const error = (detail: string) =>
    new CodexSecurityError(`Could not read AVIT template ${path}: ${detail}`);
  const delimiter = /[,\r\n]/g;
  let i = 0;
  let fields: string[] = [];
  for (;;) {
    let value: string;
    if (source[i] === '"') {
      const start = i + 1;
      i = source.indexOf('"', start);
      while (i !== -1 && source[i + 1] === '"') i = source.indexOf('"', i + 2);
      value = source
        .slice(start, i === -1 ? undefined : i)
        .replaceAll('""', '"');
      if (i !== -1) i++;
    } else {
      const start = i;
      delimiter.lastIndex = i;
      i = delimiter.exec(source)?.index ?? source.length;
      value = source.slice(start, i);
    }
    if (tooLong(value, 131072))
      throw error("field larger than field limit (131072)");
    if (i === -1) throw error("unexpected end of data");
    fields.push(value);
    const end = source[i++];
    if (end === ",") continue;
    if (end === "\r" && source[i] === "\n") i++;
    if (end !== "\r" && end !== "\n" && end !== undefined)
      throw error("',' expected after '\"'");
    if (fields.some(hasText)) yield fields;
    if (end === undefined) return;
    fields = [];
  }
}

function headerKey(header: string): string {
  // Full case folding also equates ß with ss and long s with s. Dotless
  // i must stay distinct. Fold per character to avoid contextual final sigma.
  let start = 0,
    end = header.length;
  while (start < end && !hasText(header[start])) start++;
  while (end > start && !hasText(header[end - 1])) end--;
  const trimmed = header.slice(start, end);
  return Array.from(trimmed, (c) =>
    c === "ı" ? c : c.toLowerCase().toUpperCase().toLowerCase(),
  ).join("");
}

function readTemplate(template: Buffer, path: string) {
  if (!isUtf8(template))
    throw new CodexSecurityError(
      `Could not read AVIT template ${path}: invalid UTF-8`,
    );
  const rows = templateRows(
    template.toString("utf8").replace(/^\uFEFF/u, ""),
    path,
  );
  const headers: string[] = rows.next().value ?? [];
  const defaults: string[] = rows.next().value ?? [];
  if (headers.length !== defaults.length || !rows.next().done)
    throw new CodexSecurityError(
      "AVIT template must have a header and one application row",
    );
  const values = new Map(
    headers.map((header, index) => [headerKey(header), defaults[index]!]),
  );
  if (values.size !== headers.length)
    throw new CodexSecurityError("AVIT template has duplicate column names");
  for (const field of [...Object.keys(APP_FIELDS), ...FINDING_FIELDS]) {
    if (!values.has(field.toLowerCase()))
      throw new CodexSecurityError(
        `AVIT template is missing column '${field}'`,
      );
  }
  for (const [field, limit] of Object.entries(APP_FIELDS)) {
    const value = values.get(field.toLowerCase())!;
    if (!hasText(value) || tooLong(value, limit))
      throw new CodexSecurityError(
        `AVIT template '${field}' requires a value of at most ${limit} characters`,
      );
  }
  return { headers, values };
}

function narrative(text: string): string {
  if (text.length <= 1000) return text;
  // The first 1001 code points occupy at most 2002 UTF-16 units.
  const chars = Array.from(text.slice(0, 2002));
  return chars.length <= 1000 ? text : chars.slice(0, 997).join("") + "...";
}

export function renderServiceNowAvit(
  findings: readonly Finding[],
  template: Buffer,
  path: string,
): { contents: Buffer; stderr: string } {
  const { headers, values } = readTemplate(template, path);
  const lines = [row(headers)];
  let missing = 0;
  for (const finding of findings) {
    const { path, startLine, endLine = startLine } = primaryLocation(finding);
    const range = endLine === startLine ? startLine : `${startLine}-${endLine}`;
    const details = `${finding.findingId} | ${path}:${range}\n${finding.title}\n${finding.summary}\n${finding.remediation}`;
    const raw = finding.attackPath?.steps;
    const steps = (Array.isArray(raw) ? raw : [raw]).filter(hasText).join("\n");
    if (!steps) missing++;
    const cwe = finding.taxonomy.cwe.find(
      (item) => item.length <= 255 && /^CWE-[0-9]+$/i.test(item),
    );
    const { level } = finding.severity;
    values.set(
      "risk rating",
      level === "informational"
        ? "None"
        : level[0]!.toUpperCase() + level.slice(1),
    );
    values.set("cwe category", cwe?.toUpperCase() ?? "");
    values.set("vulnerability id", cwe ? "" : finding.findingId);
    values.set("steps to reproduce", narrative(csvCell(steps)));
    values.set("technical details", narrative(details));
    lines.push(row([...values.values()]));
  }
  return {
    contents: Buffer.from(lines.join("")),
    stderr: findings.length
      ? `Review Steps to reproduce before uploading. Populated steps describe the recorded attack path. Rows with no recorded steps: ${missing}.${EOL}`
      : "",
  };
}
