import { isDecimalField } from "./contract-json.js";
import type { Finding } from "./models.js";
import {
  canonicalJson,
  isNonEmptyString,
  isRecord,
  stringValues,
} from "./record.js";

type Fields = Record<string, unknown>;
type CitedFinding = Pick<Finding, "provenance" | "ruleId" | "locations"> &
  Partial<Pick<Finding, "identity" | "summary">>;

function isCitation(value: unknown): value is Fields {
  return (
    isRecord(value) &&
    typeof value["report"] === "string" &&
    Number.isInteger(value["run"]) &&
    !isDecimalField(value, "run") &&
    Number.isInteger(value["result"]) &&
    !isDecimalField(value, "result")
  );
}

/** Keep reviewer order, including the remaining steps of each chain. */
export function* leadCitations({
  provenance,
}: CitedFinding): Generator<Fields> {
  if (!isRecord(provenance)) return;
  const supporting = provenance["corroboratingLeads"];
  function* steps(lead: unknown) {
    if (isCitation(lead)) yield lead;
    if (!isRecord(lead) || !Array.isArray(lead["chain"])) return;
    for (const link of lead["chain"]) {
      if (isCitation(link))
        yield "severity" in lead
          ? { ...link, severity: lead["severity"] }
          : link;
    }
  }
  yield* steps(provenance["lead"]);
  if (Array.isArray(supporting))
    for (const lead of supporting) yield* steps(lead);
}

function chainReference(finding: CitedFinding, lead: Fields, chain: Fields[]) {
  const sites = lead["locations"];
  const locations = Array.isArray(sites)
    ? sites.filter(isRecord)
    : finding.locations;
  return {
    citations: [lead, ...chain].map(({ report, run, result, ruleId }) => ({
      report,
      run,
      result,
      ruleId,
    })),
    locations: locations.map(({ path, startLine }) => ({ path, startLine })),
    description: lead["chainDescription"] || lead["summary"] || finding.summary,
  };
}

function* assessments(findings: CitedFinding[]) {
  for (const [index, finding] of findings.entries()) {
    const reported = { ruleId: finding.ruleId, identity: finding.identity };
    for (const lead of leadCitations(finding)) {
      const chain = lead["chain"];
      if (!Array.isArray(chain) || !chain.length) continue;
      const reference = chainReference(finding, lead, chain.filter(isCitation));
      const path = reference.citations;
      const keys = [canonicalJson([path, reported])];
      if (lead["affectedControl"])
        keys.push(canonicalJson([path, lead["affectedControl"]]));
      yield { keys, lead, reference, number: index + 1 };
    }
  }
}

/** Keep all assessments that connect the same ordered citations and controls. */
export function* groupedChains(findings: CitedFinding[]) {
  const pending = new Set(assessments(findings));
  const byControl = new Map<string, typeof pending>();
  for (const row of pending)
    for (const key of row.keys) {
      if (!byControl.has(key)) byControl.set(key, new Set());
      byControl.get(key)!.add(row);
    }

  for (const first of pending) {
    const numbers = new Set<number>();
    const reviews = new Set([first]);
    // Set iteration visits newly added reviews, including those that link
    // this path to a second finding through a different control.
    for (const row of reviews) {
      pending.delete(row);
      numbers.add(row.number);
      for (const key of row.keys) {
        for (const peer of byControl.get(key) ?? []) reviews.add(peer);
        byControl.delete(key);
      }
    }
    yield {
      cves: linkedCves(first.lead, first.reference.citations),
      reference: first.reference,
      numbers: [...numbers].sort((a, b) => a - b),
      reviews: Array.from(reviews, (row) => row.lead),
    };
  }
}

function linkedCves(lead: Fields, citations: Fields[]) {
  if (lead["cveIds"] != null) return stringValues(lead["cveIds"]);
  // Older reviews stored only ordered citations and the review summary.
  return [
    ...new Set(
      citations
        .map((step) => String(step["ruleId"]).toUpperCase())
        .filter((id) => /^CVE-\d{4}-\d{4,}$/u.test(id)),
    ),
  ];
}

export function ticketChains(finding: Finding) {
  return Array.from(groupedChains([finding]), ({ reference, cves }) => {
    const ids = cves.join(" → ");
    const rules = reference.citations.map(citationLabel).join(" → ");
    const lines = [];
    if (ids) lines.push(`Linked CVEs  ${ids}`);
    if (rules !== ids) lines.push(`Lead order  ${rules}`);
    return {
      path: lines.join("\n"),
      description: String(reference.description ?? ""),
    };
  });
}

export function chainReferences(finding: CitedFinding) {
  return Array.from(groupedChains([finding]), (group) => group.reference);
}

const referenceFields = [
  "report",
  "run",
  "result",
  "ruleId",
  "package",
  "versions",
  "sha256",
  "cveIds",
  "advisoryIds",
  "advisoryAliasGroups",
  "chainDescription",
];

/** Export alert references without copying source excerpts into SARIF. */
export function sarifLeads(finding: Finding) {
  const leads = Array.from(leadCitations(finding), (lead) =>
    Object.fromEntries(
      referenceFields
        .filter((key) => key in lead)
        .map((key) => [key, lead[key]]),
    ),
  );
  return leads.length ? leads : undefined;
}

function citationLabel(lead: Fields) {
  const id = lead["ruleId"];
  return isNonEmptyString(id)
    ? id
    : `${lead["report"]} runs[${lead["run"]}].results[${lead["result"]}]`;
}

export function summaryWithLeadIds(finding: Finding) {
  const labels = new Set(Array.from(leadCitations(finding), citationLabel));
  return labels.size
    ? finding.summary + "\n\nLead alerts: " + [...labels].join(", ")
    : finding.summary;
}

/** Index exact alert IDs without changing the authored finding. */
export function findingSummary(finding: Finding) {
  const chains = [];
  for (const { reviews } of groupedChains([finding])) {
    const lead = reviews[0]!;
    if (lead["chainDescription"]) {
      const ids = stringValues(lead["cveIds"]).join(" → ");
      chains.push(`Linked CVEs  ${ids || "None"}\n${lead["chainDescription"]}`);
    }
  }
  return [summaryWithLeadIds(finding), ...chains].join("\n\n");
}
