import {
  findingSummaryParts,
  groupedChains,
  leadCitations,
} from "./lead-citations";
import type { Finding, ScanManifest } from "./models";
import { asRecord, stringValues } from "./record";
import {
  appendValidation,
  assessmentLines,
  evidenceCatalog,
  evidenceLocation,
} from "./report-evidence";
import { blockText, cell } from "./report-format";

export function* leadReviewRows(scan: ScanManifest["scan"]) {
  const review = asRecord(asRecord(scan.extensions)?.leadReview);
  if (!review) return;
  yield `| Lead review | ${cell(review.status)} |`;
  if (review.reason) yield `| Review details | ${cell(review.reason)} |`;
  const counts = asRecord(review.dependencies);
  if (!counts) return;
  const {
    installed,
    locked,
    external,
    matched,
    resolved,
    inconclusive,
    inconclusiveExample,
  } = counts;
  if ([installed, matched, resolved].every(Number.isInteger)) {
    let inventory = `${installed} installed`;
    if (Number.isInteger(locked) && locked) {
      inventory += `, ${locked} from lockfiles only`;
      if (Number.isInteger(external) && external)
        inventory += ` (${external} with matching external metadata)`;
    }
    yield `| Dependency versions | ${inventory}, ${matched} matched, ${resolved} with local source |`;
    if (!installed && !locked)
      yield "| Coverage | No dependency versions identified. Check installed packages and supported lockfiles. |";
  }
  if (Number.isInteger(inconclusive) && inconclusive) {
    const detail = inconclusiveExample ? ` (${cell(inconclusiveExample)})` : "";
    yield `| Inconclusive version comparisons | ${inconclusive}${detail} |`;
  }
}

export function chainMarkdown(finding: Finding) {
  // Preserve each plain-text paragraph's line breaks in Markdown.
  const paragraph = (text: string) =>
    text
      .split("\n")
      .map((line) => blockText(line))
      .join("  \n");
  return findingSummaryParts(finding).chains.map(paragraph).join("\n\n");
}

export function attackChains(findings: Finding[]) {
  return Array.from(
    groupedChains(findings),
    ({ numbers, reference, reviews }) => {
      const lead = reviews[0];
      const { citations, description } = reference;
      const rules = citations.map((step) => step.ruleId);
      // Older reviews stored only ordered citations and the review summary.
      const ids = lead.cveIds ?? [
        ...new Set(
          rules
            .map((id) => String(id).toUpperCase())
            .filter((id) => /^CVE-\d{4}-\d{4,}$/u.test(id)),
        ),
      ];
      const details = new Set<string>();
      for (const lead of reviews) {
        const impact = asRecord(lead.attackPath)?.impact;
        const summary = blockText(asRecord(impact)?.summary);
        if (summary) details.add(`**Impact**  ${summary}`);
        const assessment = assessmentLines("Impact", impact);
        if (assessment.length) details.add(assessment.join("\n"));

        const validation = asRecord(lead.validation);
        if (validation) {
          const lines: string[] = [];
          appendValidation(lines, validation);
          const evidence = evidenceCatalog(lead)(validation);
          if (evidence.length) {
            lines.push(
              "",
              "[Source excerpts in findings.json](./findings.json)",
            );
            for (const site of new Set(evidence.map(evidenceLocation)))
              if (site) lines.push(`- ${cell(site)}`);
          }
          if (lines.length)
            details.add(["**Validation**", ...lines].join("\n"));
        }
        const fix = blockText(lead.remediation);
        if (fix) details.add(`**Fix**  ${fix}`);
      }
      return {
        numbers,
        path: rules.map(cell).join(" → "),
        cves: stringValues(ids).map(cell).join(" → "),
        description: blockText(description),
        details,
      };
    },
  );
}

export function leadEvidence(findings: Finding[]) {
  const rows = new Set<string>();
  for (const [index, finding] of findings.entries()) {
    const number = index + 1;
    for (const lead of leadCitations(finding)) {
      const original = finding.provenance.originalSeverity ?? finding.severity;
      const initial = asRecord(original)?.level;
      const level = asRecord(lead.severity ?? original)?.level;
      const comparison =
        level !== initial ? ` (initial review: ${cell(initial)})` : "";
      rows.add(
        `| [#${number} ${cell(finding.title)}](#finding-${number}) ` +
          `| ${cell(lead.ruleId)} | ${cell(level)}${comparison} ` +
          `| ${cell(lead.report)} \`runs[${lead.run}].results[${lead.result}]\` |`,
      );
    }
  }
  if (!rows.size) return [];
  const lines = [];
  const chains = attackChains(findings);
  if (chains.length) {
    lines.push("", "### Attack chains");
    for (const { path, cves, description, details, numbers } of chains) {
      const refs = Array.from(numbers, (n) => `[#${n}](#finding-${n})`).join(
        ", ",
      );
      lines.push("", `Linked CVEs  **${cves || "None"}** (${refs})`);
      if (path !== cves) lines.push("", `Lead order  ${path}`);
      lines.push("", description);
      for (const detail of details) lines.push("", detail);
    }
  }
  return [
    ...lines,
    "",
    "### Lead evidence",
    "",
    "| Finding | Rule ID | Reviewer severity | SARIF result |",
    "| --- | --- | --- | --- |",
    ...rows,
  ];
}
