import { csvCell, row, findingCsvColumns } from "./finding-csv-rows.js";
import { EOL } from "node:os";
import {
  hasRequiredFindingText as hasText,
  usesDeepPresentation,
  primaryLocation,
  explicitCandidateIds,
} from "./contract-values.js";
import {
  findingSummary,
  summaryWithLeadIds,
  ticketChains,
} from "./lead-citations.js";
import type { Finding } from "./models.js";

function hasIdentity(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

export function csvCandidateId(finding: Finding): string {
  const values = [
    ...explicitCandidateIds(finding),
    finding.extensions?.reportId,
    finding.extensions?.ledgerRowId,
  ];
  // Identity selection uses ECMAScript whitespace. CSV also retains literal
  // metadata such as FEFF when none of the fields identifies a candidate.
  return values.find(hasIdentity) ?? values.find(hasText) ?? "";
}

export function renderFindingsCsv(
  findings: readonly Finding[],
  mode: string,
): Buffer {
  const deep = usesDeepPresentation(mode, findings);
  const lines = [row(findingCsvColumns(deep))];
  for (const finding of findings) {
    const { path, startLine, endLine = startLine } = primaryLocation(finding);
    lines.push(
      row(
        [
          finding.occurrenceId,
          finding.findingId,
          ...(deep ? [csvCandidateId(finding)] : []),
          finding.title,
          findingSummary(finding),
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

// AVIT limits count Unicode code points.
function tooLong(value: string, limit: number): boolean {
  return (
    value.length > limit &&
    (value.length > limit * 2 || [...value].length > limit)
  );
}

// A quote opens a quoted cell only at its start. The strict reader allows
// mixed record endings but rejects even whitespace after the closing quote.
function* templateRows(source: string, path: string) {
  const error = (detail: string) =>
    new Error(`Could not read AVIT template ${path}: ${detail}`);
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

function readTemplate(template: Buffer, path: string) {
  let source: string;
  try {
    source = new TextDecoder("utf-8", { fatal: true }).decode(template);
  } catch (cause) {
    throw new Error(`Could not read AVIT template ${path}: invalid UTF-8`, {
      cause,
    });
  }
  const rows = templateRows(source, path);
  const headers = rows.next().value ?? [];
  const defaults = rows.next().value ?? [];
  if (headers.length !== defaults.length || !rows.next().done)
    throw new Error("AVIT template must have a header and one application row");
  const indices = new Map(
    headers.map((name, index) => [name.trim().toUpperCase(), index]),
  );
  if (indices.size !== headers.length)
    throw new Error("AVIT template has duplicate column names");
  function column(field: string) {
    const index = indices.get(field.toUpperCase());
    if (index === undefined)
      throw new Error(`AVIT template is missing column '${field}'`);
    return index;
  }
  // Check all required columns before validating application values.
  for (const field of Object.keys(APP_FIELDS)) column(field);
  const columns = {
    risk: column("Risk rating"),
    cwe: column("CWE category"),
    id: column("Vulnerability ID"),
    steps: column("Steps to reproduce"),
    details: column("Technical details"),
  };
  for (const [field, limit] of Object.entries(APP_FIELDS)) {
    const value = defaults[column(field)]!;
    if (!hasText(value) || tooLong(value, limit))
      throw new Error(
        `AVIT template '${field}' requires a value of at most ${limit} characters`,
      );
  }
  return { headers, defaults, columns };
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
  const { headers, defaults, columns } = readTemplate(template, path);
  const lines = [row(headers)];
  let missing = 0;
  let warning = "";
  for (const finding of findings) {
    const { path, startLine, endLine = startLine } = primaryLocation(finding);
    const range = endLine === startLine ? startLine : `${startLine}-${endLine}`;
    const chains = ticketChains(finding);
    const label = (i: number) => (chains.length > 1 ? `Chain ${i + 1}  ` : "");
    const details = [
      ...chains.map(({ path }, i) => label(i) + path),
      `${finding.findingId} | ${path}:${range}`,
      finding.title,
      ...chains.map(({ description }, i) => label(i) + description),
      summaryWithLeadIds(finding),
      finding.remediation,
    ].join("\n");
    const { steps: raw, summary } = finding.attackPath ?? {};
    const recorded = (Array.isArray(raw) ? raw : [raw]).filter(hasText);
    // Scans explain the reproduction in the summary. Separate steps are optional.
    const steps = recorded.join("\n") || (hasText(summary) ? summary : "");
    if (!steps) missing++;
    const cwe = finding.taxonomy.cwe.find(
      (item) => item.length <= 255 && /^CWE-[0-9]+$/i.test(item),
    );
    const { level } = finding.severity;
    const values = defaults.slice();
    values[columns.risk] =
      level === "informational"
        ? "None"
        : level[0]!.toUpperCase() + level.slice(1);
    values[columns.cwe] = cwe?.toUpperCase() ?? "";
    values[columns.id] = cwe ? "" : finding.findingId;
    values[columns.steps] = narrative(csvCell(steps));
    const capped = narrative(details);
    values[columns.details] = capped;
    if (capped !== details && chains.length) {
      warning =
        "ServiceNow’s 1,000-character limit shortened Technical details for a finding with an attack chain. See the full scan report for the complete finding." +
        EOL;
    }
    lines.push(row(values));
  }
  return {
    contents: Buffer.from(lines.join("")),
    stderr: findings.length
      ? `Review Steps to reproduce before uploading. Populated steps describe the recorded attack path. Rows with no recorded steps or summary: ${missing}.${EOL}${warning}`
      : "",
  };
}
