/* Generated from plugin lead-citations.ts. Run `pnpm generate:models`. */
import { isDecimalField } from "./contract-json.js";
import type { Finding } from "./models.js";
import { isNonEmptyString, isRecord, stringValues } from "./record.js";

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
