import { groupedChains, leadCitations, ticketChains } from "./lead-citations";
import type { Finding, ScanManifest } from "./models";
import { asRecord, isRecord, stringValues } from "./record";
import {
  appendValidation,
  assessmentLines,
  evidenceCatalog,
  evidenceLocation,
} from "./report-evidence";
import { blockText, cell } from "./report-format";

export function leadReviewWarning(scan: ScanManifest["scan"]) {
  const review = asRecord(asRecord(scan.extensions)?.leadReview);
  if (review?.status !== "incomplete") return;
  const reason = typeof review.reason === "string" ? review.reason.trim() : "";
  return reason
    ? `Lead review incomplete. ${reason}`
    : "Lead review incomplete.";
}

export function* leadReviewRows(scan: ScanManifest["scan"]) {
  const extensions = asRecord(scan.extensions);
  const chain = asRecord(extensions?.dependencyChainReview);
  if (scan.status === "completed" && typeof chain?.disposition === "string") {
    const reason = chain.reason ? " — " + cell(chain.reason) : "";
    yield `| Dependency chain review | ${cell(chain.disposition.replaceAll("_", " "))}${reason} |`;
    const reviewed = asRecord(chain.reviewed);
    if (reviewed)
      yield `| Reviewed chains | ${cell(reviewed.disposition)} — ${cell(reviewed.reason)} |`;
    if (Array.isArray(chain.deferred)) {
      for (const task of chain.deferred.filter(isRecord)) {
        const details = [
          cell(task.unverifiedStep),
          cell(task.reason),
          "Evidence needed — " + cell(task.evidenceNeeded),
        ];
        if (task.candidateId)
          details.push("Candidate " + cell(task.candidateId));
        for (const path of stringValues(task.paths)) details.push(cell(path));
        yield `| Deferred chain ${cell(task.id)} | ${details.join("<br>")} |`;
      }
    }
  }
  const review = asRecord(extensions?.leadReview);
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
  return ticketChains(finding)
    .map(({ path, description }) => paragraph(path + "\n" + description))
    .join("\n\n");
}

function chainLabel(ids: readonly unknown[]) {
  return ids.map(cell).join(" → ");
}

export function* linkedCveRows(finding: Finding) {
  // A shared chain can have different CVE labels on individual findings.
  for (const { cves } of groupedChains([finding]))
    yield `| Linked CVEs | ${chainLabel(cves) || "None"} · [How they link](#attack-chains) |`;
}

function attackChains(findings: Finding[]) {
  return Array.from(
    groupedChains(findings),
    ({ cves, numbers, reference, reviews }) => {
      const { citations, description } = reference;
      const rules = citations.map((step) => step.ruleId);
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
        path: chainLabel(rules),
        cves: chainLabel(cves),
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
