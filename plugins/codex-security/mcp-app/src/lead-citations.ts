import { isDecimalField } from "./contract-json.js";
import type { Finding } from "./models.js";
import {
  canonicalJson,
  isNonEmptyString,
  isRecord,
  stringValues,
} from "./record.js";

type Fields = Record<string, unknown>;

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
export function* leadCitations({ provenance }: Finding): Generator<Fields> {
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

function chainReference(finding: Finding, lead: Fields, chain: Fields[]) {
  return {
    citations: [lead, ...chain].map(({ report, run, result, ruleId }) => ({
      report,
      run,
      result,
      ruleId,
    })),
    description: lead["chainDescription"] || lead["summary"] || finding.summary,
  };
}

/** A path has one description but may have several independent assessments. */
export function groupedChains(finding: Finding) {
  type Group = {
    key: string;
    reference: ReturnType<typeof chainReference>;
    reviews: Fields[];
  };
  const groups = new Map<string, Group>();
  for (const lead of leadCitations(finding)) {
    const chain = lead["chain"];
    if (!Array.isArray(chain) || !chain.length) continue;
    const reference = chainReference(finding, lead, chain.filter(isCitation));
    // Within this finding the matcher has already identified the control.
    const path = canonicalJson(reference.citations);
    const group = groups.get(path);
    if (group) group.reviews.push(lead);
    else {
      // The same assessment may also support other findings.
      const control = lead["affectedControl"] ?? {
        ruleId: finding.ruleId,
        identity: finding.identity,
      };
      groups.set(path, {
        key: canonicalJson([control, path]),
        reference,
        reviews: [lead],
      });
    }
  }
  return [...groups.values()];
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

/** Index exact alert IDs without changing the authored finding. */
export function findingSummary(finding: Finding) {
  const labels = new Set<string>();
  const chains = [];
  for (const lead of leadCitations(finding)) {
    const id = lead["ruleId"];
    labels.add(
      isNonEmptyString(id)
        ? id
        : `${lead["report"]} runs[${lead["run"]}].results[${lead["result"]}]`,
    );
  }
  for (const { reviews } of groupedChains(finding)) {
    const lead = reviews[0]!;
    if (lead["chainDescription"]) {
      const ids = stringValues(lead["cveIds"]).join(" → ");
      chains.push(`Linked CVEs  ${ids || "None"}\n${lead["chainDescription"]}`);
    }
  }
  return labels.size
    ? [
        finding.summary,
        "Lead alerts: " + [...labels].join(", "),
        ...chains,
      ].join("\n\n")
    : finding.summary;
}
