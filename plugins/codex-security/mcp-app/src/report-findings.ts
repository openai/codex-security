import { explicitCandidateId, hasRequiredFindingText } from "./contract-values";
import { mergeCauses, nonblank } from "./finding-evidence";
import type { Finding, FindingLocation } from "./models";
import { asRecord, isRecord, stringValues } from "./record";
import {
  appendEvidence,
  appendValidation,
  assessmentLines,
  evidenceCatalog,
} from "./report-evidence";
import { linkedCveRows } from "./report-leads";
import {
  blockText,
  bulletSection,
  cell,
  escapeMarker,
  heading,
  normalized,
  pathLabel,
  pathText,
  strings,
  text,
} from "./report-format";

// Scoped scans share a coverage mode. Deep Scan records worker provenance
// or legacy child metadata. Standard scans also keep provenance.candidateId.
export function usesDeepPresentation(
  mode: string,
  findings: readonly Finding[],
) {
  return (
    mode === "deep_repository" ||
    (mode === "scoped_path" &&
      findings.some(
        (f) =>
          hasRequiredFindingText(f.extensions?.candidateId) ||
          hasRequiredFindingText(f.extensions?.reportId) ||
          sourceWorker(f) !== undefined,
      ))
  );
}

type Fields = Record<string, unknown>;

export function writeupReportPath(finding: Finding) {
  if (finding.writeup == null) return;
  if (!isRecord(finding.writeup))
    throw new Error("finding writeup must be an object");
  const path = finding.writeup.reportPath;
  if (
    typeof path !== "string" ||
    !/^findings\/([a-z0-9][a-z0-9._-]*)\/\1\.md$/u.test(path)
  )
    throw new Error("finding writeup has an invalid reportPath");
  return path;
}

function reportId(f: Finding) {
  return (
    [
      f.extensions?.reportId,
      f.extensions?.ledgerRowId,
      f.identity?.instance,
      f.occurrenceId,
    ].find(nonblank) ?? "Unidentified report"
  );
}

function sourceWorker({ provenance }: Finding) {
  const ids = provenance?.sourceFindingIds;
  const sources =
    Array.isArray(ids) && ids.length ? ids : provenance?.sourceFindings;
  const first = Array.isArray(sources) ? sources[0] : undefined;
  const source = isRecord(first) ? first.id : first;
  const worker =
    typeof source === "string"
      ? /^([^\n]+):[0-9]+$/u.exec(source)?.[1]
      : undefined;
  const owner = provenance?.workerId;
  return (
    worker ?? (typeof owner === "string" && owner.trim() ? owner : undefined)
  );
}

function candidateKey({ finding, number }: Report) {
  const candidate = explicitCandidateId(finding);
  // Report labels can repeat across unrelated findings.
  if (candidate === undefined) return number;
  return JSON.stringify([sourceWorker(finding), candidate]);
}

function titleParts(f: Finding, id: string) {
  const title = normalized(f.title);
  const match = /^(.+?) \[([^\[\]]+)\]$/u.exec(title);
  if (
    match &&
    [id, f.extensions?.ledgerRowId].some(
      (value) =>
        nonblank(value) &&
        (match[2] === value || match[2].startsWith(value + ";")),
    )
  )
    return { title: match[1], annotation: match[2] };
  return { title };
}

function counts(items: string[]) {
  const result = new Map<string, number>();
  for (const item of items) result.set(item, (result.get(item) ?? 0) + 1);
  return result;
}

type Report = { finding: Finding; number: number; id: string };

function groupRow(group: Report[]) {
  const ids = counts(group.map((row) => row.id));
  const titles = new Set<string>();
  const labels = group.map(({ finding, id }) => {
    const { title, annotation } = titleParts(finding, id);
    titles.add(cell(title));
    return ids.get(id)! > 1 && annotation ? annotation : id;
  });
  const repeated = counts(labels);
  const reports = [];
  const links = [];
  for (const [i, { finding, number, id }] of group.entries()) {
    const label = cell(
      repeated.get(labels[i])! > 1 && finding.identity
        ? finding.identity.instance || id
        : labels[i],
    );
    const path = writeupReportPath(finding);
    reports.push(`[${label}](#finding-${number})`);
    links.push(path ? `[Open ${label}](${path})` : `${label}: inline below`);
  }
  function levels(field: "severity" | "confidence") {
    const values = new Set<string>(
      group.map((row) => row.finding[field].level),
    );
    return ["critical", "high", "medium", "low", "informational"].filter(
      (value) => values.has(value),
    );
  }
  return (
    "| " +
    [[...titles], reports, levels("severity"), levels("confidence"), links]
      .map((items) => items.join("<br>"))
      .join(" | ") +
    " |"
  );
}

export function deepFindingRows(findings: Finding[]) {
  const rows = findings.map((finding, i) => ({
    finding,
    number: i + 1,
    id: reportId(finding),
  }));
  return Array.from(Map.groupBy(rows, candidateKey).values(), groupRow);
}

export function locationLabel(
  { path, startLine, endLine = startLine }: FindingLocation,
  formatPath = pathLabel,
) {
  return (
    `${formatPath(path)}:${startLine}` +
    (startLine === endLine ? "" : `-${endLine}`)
  );
}

function locations(f: Finding) {
  return f.locations.map((row) => locationLabel(row, pathText)).join(", ");
}

function appendRemediation(lines: string[], f: Finding) {
  const main = text(f.remediation, "No canonical remediation was recorded.");
  lines.push("", "#### Remediation", "", escapeMarker(main));
  const seen = new Set([main]);
  const originals = new Set<Fields>();
  const pending: [string, Fields][] = [["finding", f]];
  while (pending.length) {
    const [id, original] = pending.pop()!;
    if (originals.has(original)) continue;
    originals.add(original);
    const alternative = text(original.remediation);
    if (alternative && !seen.has(alternative)) {
      seen.add(alternative);
      lines.push("", `Source ${id}: ${alternative}`);
    }
    const metadata = asRecord(original.provenance);
    // Visit source findings before previous versions, preserving source order.
    if (Array.isArray(metadata?.previousFindings))
      for (const row of metadata.previousFindings.toReversed())
        if (isRecord(row)) pending.push([id, row]);
    if (Array.isArray(metadata?.sourceFindings))
      for (const source of metadata.sourceFindings.toReversed())
        if (isRecord(source) && isRecord(source.finding))
          pending.push([text(source.id, "finding"), source.finding]);
  }
  for (const [key, name] of [
    ["remediationTests", "Tests"],
    ["preventiveControls", "Preventive controls"],
  ]) {
    const values = new Set(
      Array.from(originals).flatMap((row) => strings(row[key])),
    );
    for (const line of bulletSection(name + ":", [...values])) lines.push(line);
  }
}

function asSection(value: unknown): Fields {
  return typeof value === "string"
    ? { summary: value }
    : (asRecord(value) ?? {});
}

export function findingSection(
  number: number,
  f: Finding,
  reportPath?: string,
) {
  const { severity, confidence, taxonomy } = f;
  const paths = locations(f);
  const lines = [
    `<a id="finding-${number}"></a>`,
    "",
    `### [${number}] ${heading(f.title, "Untitled finding")}`,
    "",
    "| Field | Value |",
    "| --- | --- |",
    `| Severity | ${cell(severity.level)} |`,
    `| Confidence | ${cell(confidence.level)} |`,
    `| Confidence rationale | ${cell(confidence.rationale)} |`,
    `| Category | ${cell(taxonomy.category)} |`,
    `| CWE | ${cell(taxonomy.cwe.join(", "))} |`,
    ...linkedCveRows(f),
    `| Affected lines | ${paths.replaceAll("|", "\\|")} |`,
  ];
  function section(label: string, content: string) {
    lines.push("", `#### ${label}`, "", content);
  }
  if (reportPath) {
    const link = `See the [detailed technical write-up](${reportPath}).`;
    for (const label of [
      "Summary",
      "Validation",
      "Dataflow",
      "Reachability",
      "Severity",
    ])
      section(label, link);
    if (
      [f.provenance?.sourceFindings, f.provenance?.previousFindings].some(
        (v) => Array.isArray(v) && v.length,
      )
    )
      appendRemediation(lines, f);
    else section("Remediation", link);
    return lines;
  }

  function bullets(label: string, values: string[]) {
    for (const line of bulletSection(label + ":", values)) lines.push(line);
  }
  section(
    "Summary",
    blockText(f.summary, "No canonical finding summary was recorded."),
  );
  const citations = evidenceCatalog(f);
  const cause = asSection(mergeCauses(f));
  const rootSummary = blockText(cause.summary);
  const controls = citations(cause);
  if (nonblank(cause.code) && !controls.some((row) => row.code === cause.code))
    controls.push({
      code: cause.code,
      label: "Broken control",
      language: cause.language,
      location: f.locations.find((row) => row.role === "root_control"),
    });
  if (rootSummary || controls.length) {
    lines.push("", "#### Root Cause", "");
    if (rootSummary) lines.push(rootSummary);
    appendEvidence(lines, controls);
  }
  const validation = asRecord(f.validation) ?? {};
  lines.push("", "#### Validation");
  appendValidation(lines, validation, citations, confidence);

  const attack = asRecord(f.attackPath) ?? {};
  const flows = [attack.dataFlow, attack.dataflow, attack.data_flow].map(
    asSection,
  );
  const flow = (key: string) => flows.map((row) => row[key]).find(nonblank);
  const reach = asSection(attack.reachability);
  const reproduction = blockText(attack.summary);
  const reachability = blockText(reach.summary);
  // Without a reachability summary, that section shows the reproduction.
  if (reproduction && reachability && reproduction !== reachability)
    section("Reproduction summary", reproduction);
  section(
    "Dataflow",
    blockText(flow("summary")) ||
      `The canonical finding records the affected path at ${paths}, but no expanded source-to-sink narrative was recorded.`,
  );
  bullets("Attack steps", strings(attack.steps));
  function field(label: string, value: unknown) {
    if (value) lines.push("", `- **${label}:** ${text(value, "not recorded")}`);
  }
  const endpoints = ["Source", "Sink", "Outcome"];
  for (const label of endpoints) field(label, flow(label.toLowerCase()));
  const transformations = new Set(
    flows.flatMap((row) => stringValues(row.transformations)).filter(nonblank),
  );
  bullets(
    "Transformations",
    Array.from(transformations, (v) => text(v)),
  );
  appendEvidence(lines, citations(attack, ...flows));

  section(
    "Reachability",
    reachability ||
      reproduction ||
      "Reachability was not recorded beyond the canonical finding summary and affected locations.",
  );
  field("Attacker", reach.attacker);
  field("Entry point", reach.entrypoint);
  for (const label of endpoints) field(label, reach[label.toLowerCase()]);
  bullets("Preconditions", [
    ...new Set([
      ...strings(attack.preconditions),
      ...strings(reach.preconditions),
    ]),
  ]);
  bullets("Assumptions", strings(attack.assumptions));
  bullets("Existing controls", strings(attack.controls));
  bullets("Blind spots", strings(attack.blindspots));
  bullets("Limitations", strings(attack.limitations));
  appendEvidence(lines, citations(reach));

  const level = severity.level[0].toUpperCase() + severity.level.slice(1);
  const rationale = text(
    severity.rationale,
    `The scan assigned ${severity.level} severity; no separate canonical severity rationale was recorded.`,
  );
  section("Severity", `**${level}** — ${rationale}`);
  lines.push(
    "",
    blockText(
      severity.changeConditions,
      "Additional runtime or deployment evidence could raise or lower this severity.",
    ),
  );
  for (const label of ["Impact", "Likelihood"]) {
    const details = assessmentLines(label, attack[label.toLowerCase()]);
    if (details.length) lines.push("", ...details);
  }
  appendRemediation(lines, f);
  return lines;
}
