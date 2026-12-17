import { isDeepStrictEqual } from "node:util";
import { compareCodePoints } from "./helpers/json";
import type {
  CoverageDocument,
  Finding,
  FindingsDocument,
  ScanManifest,
} from "./models";
import { isRecord } from "./record";
import {
  blockText,
  bulletSection,
  cell,
  heading,
  pathText,
  strings,
  text,
} from "./report-format";
import {
  deepFindingRows,
  findingSection,
  usesDeepPresentation,
  writeupReportPath,
} from "./report-findings";
import { leadReviewRows, leadEvidence } from "./report-leads";
import { trackingReviewState } from "./sealed-contract";
import { sections } from "./threat-model-render";

const severity = ["critical", "high", "medium", "low", "informational"];
const dispositions = {
  reported: "Reported",
  no_issue_found: "No issue found",
  rejected: "Rejected",
  not_applicable: "Not applicable",
  needs_follow_up: "Needs follow-up",
};

function paths(items: string[]) {
  return items.map(pathText).join(", ") || "none";
}

// Sections can exceed the engine's function argument limit.
function appendLines(lines: string[], section: string[]) {
  for (const line of section) lines.push(line);
}

function coverageLines(coverage: CoverageDocument) {
  const lines: string[] = [];
  if (coverage.surfaces.length) {
    lines.push(
      "",
      "## Reviewed Surfaces",
      "",
      "| Surface | Risk Area | Outcome | Notes |",
      "| --- | --- | --- | --- |",
    );
    for (const surface of coverage.surfaces) {
      const receipts = surface.receiptRefs?.join(", ");
      const notes =
        (surface.notes ?? "No additional canonical notes were recorded.") +
        (receipts ? " Evidence: " + receipts : "");
      lines.push(
        "| " +
          [
            surface.label,
            surface.riskArea ?? "not recorded",
            dispositions[surface.disposition],
            notes,
          ]
            .map(cell)
            .join(" | ") +
          " |",
      );
    }
  }
  const notes = (coverage.deferred ?? []).map((item) => {
    const reason = blockText(
      item.reason,
      "Deferred review requires follow-up.",
    );
    let prompt = `Review deferred unit ${text(item.id, "unknown")} and close its stated proof gap.`;
    if (item.paths?.length) prompt += ` Paths: ${paths(item.paths)}.`;
    if (item.surfaceIds?.length)
      prompt += ` Surfaces: ${strings(item.surfaceIds).join(", ")}.`;
    return `${reason}\n  - Follow-up prompt: ${prompt}`;
  });
  appendLines(lines, bulletSection("## Deferred Requested Work", notes));
  if (coverage.openQuestions?.length) {
    lines.push("", "## Open Questions And Follow Up", "");
    for (const row of coverage.openQuestions) {
      lines.push("- " + blockText(row.question, "Unspecified open question."));
      if (text(row.followUpPrompt))
        lines.push("  - Follow-up prompt: " + text(row.followUpPrompt));
    }
  }
  return lines;
}

function modelLines(scan: ScanManifest["scan"], coverage: CoverageDocument) {
  const model: Record<string, unknown> = scan.threatModel ?? {};
  const lines = ["", "## Threat Model", ""];
  if (
    model.format === "markdown" &&
    typeof model.content === "string" &&
    model.content.trim()
  )
    lines.push(model.content);
  else {
    lines.push(
      blockText(
        model.summary,
        "No explicit canonical threat-model summary was recorded.",
      ),
    );
    for (const [heading, key] of sections)
      appendLines(
        lines,
        bulletSection(`### ${heading}\n`, strings(model[key])),
      );
  }
  function otherModels(rows: unknown) {
    return (
      Array.isArray(rows) &&
      rows.some(
        (row) =>
          isRecord(row) &&
          isRecord(row.threatModel) &&
          !isDeepStrictEqual(row.threatModel, model),
      )
    );
  }
  const source = otherModels(scan.reviewState?.reviews)
    ? "`scan.reviewState.reviews` in the [scan manifest](scan-manifest.json)"
    : scan.coverageRef && otherModels(coverage.reviews)
      ? "`reviews` in the [coverage record](coverage.json)"
      : undefined;
  if (source)
    lines.push(
      "",
      `Additional worker threat models are recorded under ${source}.`,
    );
  return lines;
}

export function isReportable(finding: FindingsDocument["findings"][number]) {
  return finding.severity.level !== "informational";
}

export function compareFindings(a: Finding, b: Finding) {
  return (
    severity.indexOf(a.severity.level) - severity.indexOf(b.severity.level) ||
    compareCodePoints(a.occurrenceId, b.occurrenceId) ||
    compareCodePoints(a.title, b.title)
  );
}

export function findingsNotice(
  status: ScanManifest["scan"]["status"],
  count: number,
  note = "",
) {
  if (status === "completed")
    return note || (count ? "" : "No findings were reported.");
  if (count)
    return "The scan stopped early. These findings reflect a partial review.";
  return (
    (note || "No findings were retained before the scan stopped.") +
    " The scan did not complete. No vulnerability conclusion can be drawn."
  );
}

export function scanReport(
  manifest: ScanManifest,
  document: FindingsDocument,
  coverage: CoverageDocument,
) {
  const { scan } = manifest;
  const { scope, target } = scan;
  if (scan.review && !scan.coverageRef)
    coverage = trackingReviewState(scan) as CoverageDocument;
  const findings = document.findings.filter(isReportable).sort(compareFindings);
  const links = findings.map(writeupReportPath);
  const linked = links.filter((link) => link !== undefined);
  if (new Set(linked).size !== linked.length)
    throw new Error(
      "Reportable findings have duplicate writeup reportPath values.",
    );
  const deepRows = usesDeepPresentation(coverage.mode, findings)
    ? deepFindingRows(findings)
    : undefined;
  function mix(field: "severity" | "confidence") {
    return (
      severity
        .flatMap((level) => {
          const count = findings.filter((f) => f[field].level === level).length;
          return count ? [`${level}: ${count}`] : [];
        })
        .join(", ") || "none"
    );
  }
  const chunks: Buffer[] = [];
  let lines = [
    "# Security Review: " + heading(target.displayName, "Unknown target"),
    "",
    "## Scope",
    "",
    blockText(
      scope.summary,
      "The scan was configured for the include paths and exclusions listed below.",
    ),
    "",
    "- Scan mode: " + coverage.mode,
    "- Target kind: " + text(target.kind),
    "- Target ID: " + text(target.targetId),
  ];
  if (text(target.baseRevision) || text(target.headRevision))
    lines.push(
      `- Revision range: ${text(target.baseRevision, "unknown")}...${text(target.headRevision, "unknown")}`,
    );
  if (text(target.revision)) lines.push("- Revision: " + text(target.revision));
  if (text(target.snapshotDigest))
    lines.push("- Snapshot digest: " + text(target.snapshotDigest));
  lines.push(
    "- Included paths: " + paths(coverage.includePaths),
    "- Excluded paths: " + paths(coverage.excludePaths),
  );
  if (!scan.coverageRef && scan.review?.deferredCount)
    lines.push("- Deferred review items: " + scan.review.deferredCount);
  const reviewed = strings(scope.artifactsReviewed);
  if (reviewed.length)
    lines.push("- Artifacts reviewed: " + reviewed.join(", "));
  if (text(scope.context)) lines.push("- Scan context: " + text(scope.context));
  const limitations = strings(scope.limitations);
  for (const row of coverage.explicitExclusions ?? [])
    limitations.push(
      `Excluded ${row.pattern ? pathText(row.pattern) : "unspecified"}: ${text(row.reason, "reason not recorded")}`,
    );
  appendLines(lines, bulletSection("Limitations and exclusions:", limitations));
  lines.push(
    "",
    "### Scan Summary",
    "",
    "| Field | Value |",
    "| --- | --- |",
    `| Scan outcome | ${scan.status} |`,
    ...leadReviewRows(scan),
  );
  if (deepRows) lines.push(`| Reportable DSS findings | ${deepRows.length} |`);
  lines.push(
    `| ${deepRows ? "Report instances" : "Reportable findings"} | ${findings.length} |`,
    `| ${deepRows ? "Report severity mix" : "Severity mix"} | ${mix("severity")} |`,
    `| ${deepRows ? "Report confidence mix" : "Confidence mix"} | ${mix("confidence")} |`,
    `| Validation mode | ${cell(scope.validationMode ?? "not recorded")} |`,
    "",
    "Canonical artifacts: `scan-manifest.json` and `findings.json`. This report is a deterministic projection of those files.",
  );
  appendLines(lines, modelLines(scan, coverage));
  lines.push("", "## Findings", "");
  const count = document.findings.length - findings.length;
  const note = count
    ? `This report omits details for ${count} informational ${count === 1 ? "finding" : "findings"}. ` +
      "See `findings.json` or export the findings as SARIF or CSV."
    : "";
  if (!findings.length) {
    lines.push(
      note ? "### No reportable findings" : "### No findings",
      "",
      findingsNotice(scan.status, 0, note),
    );
  } else {
    const notice = findingsNotice(scan.status, findings.length);
    if (notice) lines.push(notice, "");
    if (note) lines.push(note, "");
    if (deepRows) {
      lines.push(
        "| Findings | Reports | Severity | Confidence | Detailed write-up |",
        "| --- | --- | --- | --- | --- |",
      );
      appendLines(lines, deepRows);
    } else {
      lines.push(
        "| Finding | Severity | Confidence | Detailed write-up |",
        "| --- | --- | --- | --- |",
      );
      for (const [index, finding] of findings.entries()) {
        const link = links[index]
          ? `[Open report](${links[index]})`
          : "inline below";
        lines.push(
          `| [${cell(finding.title)}](#finding-${index + 1}) | ${finding.severity.level} | ${finding.confidence.level} | ${link} |`,
        );
      }
    }
    for (const line of leadEvidence(findings)) lines.push(line);
    lines.push(
      "",
      "### Confidence Scale",
      "",
      "| Label | Meaning |",
      "| --- | --- |",
      "| high | Direct evidence supports the finding with no material unresolved blocker. |",
      "| medium | Evidence supports a plausible issue, but material runtime or reachability proof remains. |",
      "| low | Evidence is incomplete and the item is retained only for explicit follow-up. |",
    );
    for (const [index, finding] of findings.entries()) {
      // Encode completed sections as we go. Keep the last one with any
      // remaining sections so trimEnd still applies to the end of the report.
      chunks.push(Buffer.from(lines.join("\n") + "\n\n"));
      lines = findingSection(index + 1, finding, links[index]);
    }
  }
  if (scan.hardening)
    lines.push(
      "",
      "## Structural Hardening",
      "",
      "The scan also produced derived, unsealed design guidance based on the complete finding collection. These proposals describe options and tradeoffs; they do not indicate that any finding has been remediated.",
      "",
      `[Open the structural hardening portfolio](${scan.hardening.portfolioPath})`,
    );
  appendLines(lines, coverageLines(coverage));
  chunks.push(Buffer.from(lines.join("\n").trimEnd() + "\n"));
  return chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks);
}
