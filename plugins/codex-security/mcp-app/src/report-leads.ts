import { groupedChains, leadCitations } from "./lead-citations";
import type { Finding, ScanManifest } from "./models";
import { asRecord, stringValues } from "./record";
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

export function attackChains(finding: Finding) {
  return groupedChains(finding).map(({ key, reference, reviews }) => {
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
      for (const [label, value] of Object.entries({
        Impact: typeof impact === "string" ? impact : asRecord(impact)?.summary,
        Validation: asRecord(lead.validation)?.summary,
        Fix: lead.remediation,
      })) {
        const text = blockText(value);
        if (text) details.add(`**${label}**  ${text}`);
      }
    }
    return {
      key,
      path: rules.map(cell).join(" → "),
      cves: stringValues(ids).map(cell).join(" → "),
      description: blockText(description),
      details,
    };
  });
}

type Chain = ReturnType<typeof attackChains>[number];

export function leadEvidence(findings: Finding[]) {
  const rows = new Set<string>();
  const chains = new Map<string, Chain & { numbers: Set<number> }>();
  for (const [index, finding] of findings.entries()) {
    const number = index + 1;
    // One chain can corroborate several ordinary findings.
    for (const chain of attackChains(finding)) {
      const item = chains.get(chain.key) ?? {
        ...chain,
        numbers: new Set<number>(),
      };
      for (const detail of chain.details) item.details.add(detail);
      item.numbers.add(number);
      chains.set(chain.key, item);
    }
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
  if (chains.size) {
    lines.push("", "### Attack chains");
    for (const {
      path,
      cves,
      description,
      details,
      numbers,
    } of chains.values()) {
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
