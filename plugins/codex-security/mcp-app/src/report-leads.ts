import { leadCitations } from "./lead-citations";
import type { Finding, ScanManifest } from "./models";
import { asRecord, isRecord, stringValues } from "./record";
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

type Chain = { path: string; cves: string; description: string };

export function attackChains(finding: Finding) {
  const chains: Chain[] = [];
  for (const lead of leadCitations(finding)) {
    if (!Array.isArray(lead.chain) || !lead.chain.length) continue;
    const steps = [lead, ...lead.chain.filter(isRecord)];
    const rules = steps.map((step) => step.ruleId);
    // Older reviews stored only ordered citations and the review summary.
    const ids = lead.cveIds ?? [
      ...new Set(
        rules
          .map((id) => String(id).toUpperCase())
          .filter((id) => /^CVE-\d{4}-\d{4,}$/u.test(id)),
      ),
    ];
    chains.push({
      path: rules.map(cell).join(" → "),
      cves: stringValues(ids).map(cell).join(" → "),
      description: blockText(
        lead.chainDescription || lead.summary || finding.summary,
      ),
    });
  }
  return chains;
}

export function leadEvidence(findings: Finding[]) {
  const rows = [];
  const chains = new Map<string, Chain & { numbers: Set<number> }>();
  for (const [index, finding] of findings.entries()) {
    const number = index + 1;
    // One chain can corroborate several ordinary findings.
    for (const chain of attackChains(finding)) {
      const key = JSON.stringify(chain);
      const item = chains.get(key) ?? { ...chain, numbers: new Set<number>() };
      item.numbers.add(number);
      chains.set(key, item);
    }
    for (const lead of leadCitations(finding)) {
      const original = finding.provenance.originalSeverity ?? finding.severity;
      const initial = asRecord(original)?.level;
      const level = asRecord(lead.severity ?? original)?.level;
      const comparison =
        level !== initial ? ` (initial review: ${cell(initial)})` : "";
      rows.push(
        `| [#${number} ${cell(finding.title)}](#finding-${number}) ` +
          `| ${cell(lead.ruleId)} | ${cell(level)}${comparison} ` +
          `| ${cell(lead.report)} \`runs[${lead.run}].results[${lead.result}]\` |`,
      );
    }
  }
  if (!rows.length) return [];
  const lines = [];
  if (chains.size) {
    lines.push("", "### Attack chains");
    for (const { path, cves, description, numbers } of chains.values()) {
      const refs = Array.from(numbers, (n) => `[#${n}](#finding-${n})`).join(
        ", ",
      );
      lines.push("", `Linked CVEs  **${cves || "None"}** (${refs})`);
      if (path !== cves) lines.push("", `Lead order  ${path}`);
      lines.push("", description);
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
