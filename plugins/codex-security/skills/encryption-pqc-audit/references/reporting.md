# Report for decisions and verification

Lead with the decision, consequence, owner and next check. Distinguish current weaknesses, migration dependencies, policy decisions and evidence gaps. Name the scope and date. Give a concrete sequence with acceptance and rollback criteria where relevant.

The [host](codex-security-integration.md) owns its native findings and primary report. An executive brief is a supplement. Copy `native_finding` only from an actual canonical finding you read, preserving its identifiers and severity. Omit it for drafts.

## Evidence register

Use the [standalone contract](../assets/report.schema.json) for a requested local register. Keep exact source locations and revisions, evidence roles, observation times, limitations and digests when available. Give every reference a source ID and a locator such as a line, stanza or event field. Reconcile IDs, counts and citations with the evidence. A valid schema alone cannot verify these relationships.

Include all ten [key domains](key-management.md) exactly once. Rate only observed scenarios with decisive evidence and the required [NIST inputs](risk-methodology.md). Otherwise leave severity and NIST result null. Keep migration priority independent. Preserve conflicting claims, gaps and their next checks. Avoid an overall rating when material paths remain unassessed.

Validate with an approved local Draft 2020-12 validator including date-time checks when available. Disclose checks skipped. Preserve original tool output separately. Label model judgments, versions, settings and measured results accurately.

## Executive report

Write `review-evidence.json` and a self-contained `report.html` in a new user-selected directory outside the evidence and skill. Use the [template](../assets/executive-report.html) and [styles](../assets/report.css). If local artifact tools are unavailable, give a Markdown report and disclose the missing files.

- Escape all evidence as text, including URLs and titles. Fill `_TEXT` slots with escaped text and `_HTML` slots with locally composed semantic markup containing only escaped values. Replace placeholders in one pass so values cannot introduce new slots.
- Inline the bundled CSS in `{{INLINE_CSS}}`. Preserve the content security policy and fixed fragment links. Never embed imported HTML, SVG, scripts, event handlers, remote assets or secrets. Never publish the report.
- Use a table or list for each register. Show gaps in the architecture and include each known leg. Reconcile totals and omissions, verify all slots and links and inspect the output when an approved viewer is available.
