import { canonicalJson } from "./record.js";
import type { validationHistory } from "./saved-validation-assessments.js";
import { formatSecurityPolicyText as escapeTerminalText } from "./security-policy.js";
import type {
  ValidationItemRecord,
  ValidationProviderAssessment,
} from "./validation-provider.js";

/** Shorten AWS resource names in narrative only. IDs and links remain intact. */
export function resourceNames(reason: string): string {
  return reason
    .replace(/\barn:aws[\w-]*:[^\s),]+/gu, (arn) => {
      const parts = arn.split("/");
      const name =
        arn.includes(":loadbalancer/") && parts.length >= 4
          ? parts.at(-2)
          : parts.at(-1);
      return name || arn;
    })
    .replaceAll("network://aws/internet", "the internet")
    .replaceAll("query_network_reachability", "A network reachability check")
    .replaceAll("returned EXPOSED via", "found public access through")
    .replaceAll(" -> ", " → ");
}

export function issueExposure(reachable: boolean | undefined, unknown: string) {
  if (reachable === true) return "reachable from attacker";
  if (reachable === false) return "not reachable from attacker";
  return unknown;
}

function itemConclusion(record: ValidationItemRecord, ids: string[]): string {
  const verdict = record.terminalStatus
    ? `${record.verdict} (validation run ${record.terminalStatus})`
    : record.verdict;
  const severity =
    record.severityBefore === record.severityAfter
      ? `Codex severity ${record.severityBefore} retained`
      : `${record.severityBefore} → ${record.severityAfter}`;
  const bases = [...new Set(record.reasons.map((reason) => reason.basis))];
  const items =
    ids.length === 1 ? `Item ${record.itemId}` : `Items ${ids.join(", ")}`;
  const lines = [`${items}: ${severity}.`];
  if (record.issueId)
    lines.push(
      `Issue ${record.issueId}${record.issueUnlinked ? " (membership unconfirmed)" : ""}.`,
    );
  if (record.issueFindingCount !== undefined)
    lines.push(`Findings in issue: ${record.issueFindingCount}.`);
  if (record.resultScope === "issue") {
    lines.push(
      `Issue-level verdict: ${verdict}; issue severity: ${record.providerSeverity ?? "not returned"}.`,
      "Not individually validated.",
    );
  } else {
    lines.push(`Verdict: ${verdict}.`);
    if (record.issueVerdict)
      lines.push(`Issue-level verdict: ${record.issueVerdict}.`);
    if (record.providerSeverity)
      lines.push(`Issue severity: ${record.providerSeverity}.`);
    if (record.resultScope === "finding" && record.validationArtifactId)
      lines.push(
        "This provider verdict does not establish that the submitted flaw was reproduced.",
      );
  }
  if (record.statusMessage) lines.push(record.statusMessage);
  // Tenzai uses issueId for a finding's display ID.
  if (
    record.resultScope === "issue" ||
    (record.issueId && record.provider !== "tenzai")
  ) {
    const exposure = issueExposure(record.reachableFromAttacker, "unknown");
    lines.push(`Issue reachability: ${exposure}.`);
    const context = record.reasons.find((reason) =>
      reason.reason.startsWith("Basis:"),
    );
    if (context) lines.push(`Context: ${resourceNames(context.reason)}`);
  }
  if (record.joinedValidatedIssue)
    lines.push("This finding joined an issue Continuum had already validated.");
  if (bases.length) lines.push(`Reason bases: ${bases.join(", ")}.`);
  if (record.freshness.stale) lines.push("Evidence predates this submission.");
  if (record.unavailable) lines.push(record.unavailable);
  return lines.join(" ");
}

/** Combine identical issue conclusions only. Preserve every detailed report and record. */
export function validationSummary(
  assessments: readonly ValidationProviderAssessment[],
) {
  const groups = Map.groupBy(
    assessments,
    ({ record, disposition, unavailable }, index) => {
      if (
        record?.provider === "continuum" &&
        record.resultScope === "issue" &&
        record.issueArn &&
        record.validationArtifactId &&
        record.freshness.evidenceCreatedAt &&
        disposition === "reportable" &&
        !unavailable
      ) {
        // Exclude only submission identity. In particular, evidence IDs,
        // freshness, severity, reasons, and status must all agree.
        const { itemId, findingId, findingArn, submittedAt, ...issue } = record;
        return canonicalJson(issue);
      }
      return index;
    },
  );
  return Array.from(groups.values(), (group) => {
    const { record, report } = group[0]!;
    if (!record) return escapeTerminalText(report, true);
    const ids = group.map((item) => item.record!.itemId);
    return escapeTerminalText(itemConclusion(record, ids));
  }).join("\n");
}

export function formatValidationHistory(
  scanId: string,
  items: Awaited<ReturnType<typeof validationHistory>>,
) {
  const lines = [`Validation history for ${scanId}`];
  if (!items.length) lines.push("No saved assessments for this selection.");
  for (const { itemId, history } of items) {
    lines.push("", itemId);
    for (const entry of history) {
      const at = entry.requestedAt ?? entry.submittedAt;
      const scope =
        entry.provider === "tenzai" ? entry.target : entry.resultScope;
      lines.push(
        `  ${at}  ${entry.provider} (${entry.source})  ${entry.verdict}${scope ? " (" + scope + ")" : ""}${entry.freshness.stale ? " [stale]" : ""}  ${entry.findingId}`,
      );
    }
  }
  return escapeTerminalText(lines.join("\n"), true) + "\n";
}
