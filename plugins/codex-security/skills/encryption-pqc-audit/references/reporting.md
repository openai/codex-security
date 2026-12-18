# Report for decisions and verification

Lead with the decision, consequence, owner and next check. Distinguish current weaknesses, migration dependencies, policy decisions and evidence gaps. Name the scope and date. Give a concrete sequence with acceptance and rollback criteria where relevant.

## Vulnerabilities

Use the [scan workflow](codex-security-integration.md) for repository vulnerabilities. The host writes `findings.json`, `scan-manifest.json` and `report.md`. Link those outputs after successful completion. Never parse the report back into findings, replace the host files or import a second scan.

Keep evidence, severity, confidence and remediation in the native finding fields so consumers can use them directly. No custom extension is required. With no scan, distinguish supported observations from unverified claims and state that no findings were saved.

## Evidence register

Use the [PQC register](../assets/report.schema.json) for observations, key coverage, migration priorities, deadlines, architecture, policy decisions and gaps. Reference local observations from decisions with `observation_ids`. Keep exact source locations and revisions, evidence roles, observation times, limitations and digests when available. Give every reference a source ID and a locator such as a line, stanza or event field.

If an observed control also explains a saved vulnerability, cite the completed `findings.json` in `sources` with its digest when available. Copy the document's `scanId` and the matching row's `findingId` and `occurrenceId` into `native_finding`. Verify the match against the control and location. Omit the link for drafts, unverified matches and migration tasks. Reconcile IDs, counts and citations against the originals.

Include all ten [key domains](key-management.md) exactly once. Rate only observed scenarios with decisive evidence and the required [NIST inputs](risk-methodology.md). Otherwise leave the NIST result null. Keep migration priority independent. Preserve conflicting claims, gaps and their next checks. Avoid an overall rating when material paths remain unassessed.

Validate with an approved local Draft 2020-12 validator including date-time checks when available. Disclose checks skipped. Preserve original tool output separately. Label model judgments, versions, settings and measured results accurately.

## Executive report

Summarize the PQC plan in the response. For a full workbench audit, save a self-contained `report.html` alongside `review-evidence.json` using the [template](../assets/executive-report.html) and [styles](../assets/report.css). For a narrow question, give the answer inline unless the user requests files.

- In the workbench, follow [artifact storage](../../../references/artifact-storage.md). After completion, use `save_codex_security_artifact` with the authorized `targetPath`, persistent storage and a fresh `artifacts/encryption-pqc-audit/<review-id>/` directory. Link only returned paths. Leave sealed scans intact.
- Follow SDK and worker handoffs exactly. If the caller owns completion, return the assigned output without writing additional files.
- Outside the host, use a new user-selected directory outside the evidence and skill. Never overwrite files or follow linked destinations. If storage is unavailable, give the report in Markdown and disclose the missing files.

## Rendering

- Escape all evidence as text, including URLs and titles. Fill `_TEXT` slots with escaped text and `_HTML` slots with locally composed semantic markup containing only escaped values. Replace placeholders in one pass so values cannot introduce new slots.
- Inline the bundled CSS in `{{INLINE_CSS}}`. Preserve the content security policy and fixed fragment links. Never embed imported HTML, SVG, scripts, event handlers, remote assets or secrets. Never publish the report.
- Use a table or list for each register. Show gaps in the architecture and include each known leg. Reconcile totals and omissions, verify all slots and links and inspect the output when an approved viewer is available.
