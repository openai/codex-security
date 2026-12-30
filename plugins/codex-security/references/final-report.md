# Final Scan Results

The canonical inputs are `scan-manifest.json` and `findings.json`. The host validates and seals those documents and evidence, then projects `report.md`. Do not author or repair that report, parse it back into findings, or use it to fill gaps in canonical evidence. Follow `artifact-storage.md` for retained files.

## Ownership And Submission

Use the scan runtime's checkpoint writer and completion owner. Preserve authoritative metadata and identity throughout. Save the threat model, findings and pending candidates in early checkpoints. A checkpoint keeps the review open. Submit the final draft only when the assigned review is finished.

Check the draft receipt for warnings about missing files or line ranges beyond the end of a file. Standard scans and Deep discovery workers check in-scope `locations` and `codeEvidence` against the current checkout. Reopen the cited source and correct the draft before finishing. Follow the identity correction rules below if the primary location changes. Keep the finding and describe any unresolved uncertainty if you cannot verify the source.

Completion records remaining citation warnings in the manifest when it can verify the original checkout. These checks skip diff scans, imported reports and previously sealed results. They do not establish that a quoted snippet matches the source or that the finding is valid.

Completion validates existing artifacts; it does not perform missing phases or create an absent draft. Do not claim completion or finish an existing scan goal until finalization succeeds and the generated report exists. No new goal is required by this reference.

If completion includes supplemental `validation`, link its report and summarize its conclusions separately from the sealed source findings. An unavailable provider does not invalidate the completed source scan.

## Finding Semantics

Use `schemas/tools/scan-draft.schema.json` for new drafts and `finding-detail-fields.md` for rich fields. Supply:

- An evidence-supported lowercase vulnerability-family `ruleId`, `taxonomy.category`, known `taxonomy.cwe` values (or `[]`), and genuine `provenance.source`. Use `local_plugin` only for findings this plugin discovered; preserve worker/source provenance and candidate identity.
- Verified source locations, including the broken control or sink and materially affected entry points or concrete implementations. Preserve independently vulnerable instances. Group observations only when they share the broken control and remediation, not merely a CWE.
- A concise summary, root cause, validation basis, attacker dataflow and reachability, calibrated severity and confidence, counterevidence, and practical remediation. Classify by the primary broken control; describe secondary impacts without inventing additional vulnerabilities.
- Nonempty exact snippets in `codeEvidence` when supplied, with valid evidence references. Retain the analysis and code that establish the claim rather than repeating a location table in prose.
- `severity.changeConditions` as one nonempty string when present; combine multiple attack-path change conditions into that string. Keep `remediation` a string; `remediationTests` and `preventiveControls` are arrays of strings.

Use `scope` for reviewed context, artifacts, runtime/test status, validation mode, and limitations. Preserve the completed canonical `threatModel`, including source citations and uncertainty; do not reconstruct it from the final findings. A supplied or completed Markdown model is retained as `{ "format": "markdown", "content": "<exact model text>" }`. A historical context file can supply missing content but must not replace a newer canonical model.

The generated `report.md` counts informational findings and omits their details. Read those findings in `findings.json` or export them as SARIF, CSV, or HTML.

## Review State And Pending Work

Keep unfinished requested work and essential in-scope proof gaps in `reviewState.deferred`. Standard reports can show only the count of deferred items. On the final submission, summarize each material gap that remains open in `scope.limitations`. Include the candidate ID, relevant location, missing evidence and next check. For a parser, name the selector and locked version if known. Keep raw reviewer payloads and sensitive values out of the summary. If the check needs access outside the authorized inputs, state that prerequisite. Retain optional follow-up in `reviewState.openQuestions`. These notes are checkpoint bookkeeping, not measured file coverage, and do not change the scan execution outcome.

Standard and diff drafts use `{ surfaces, explicitExclusions, deferred }`. Give surfaces meaningful labels and schema-defined dispositions, preserving saved surface IDs in updates. Retain reasons and evidence for rejected, not-applicable, and follow-up work. Open questions may be strings or `{ question, followUpPrompt? }` objects. An open question does not prevent the configured review from finishing.

To edit a saved task, send its deferred `id` and preserve its `candidateId` if present. If several tasks share a candidate, an edit requires the explicit task ID even when submitting just one row. An unchanged batch can be retried with the original input. Match IDs in `assignedSurfaces` or `assignedDeferred` to their zero-based input rows. Use each task ID only once and choose an unused ID for new work. If older checkpoints reused a task ID for different candidates, use the distinct IDs returned in the retained review state. Full review state is saved in the draft manifest and retained checkpoints, or in the bound worker’s `result.json`. Omitting a saved task from the final draft does not close it. Close a generic saved task in the final Standard or diff draft with `reviewState.resolvedDeferred: [{ id, reason }]`. Keep unfinished tasks deferred and update linked surfaces by ID. Candidate-linked tasks close through findings or terminal dispositions. Deep parents cannot close worker tasks. Original checkpoints remain unchanged.

The workbench assigns IDs to new surfaces and derives a finding's `identity` when omitted. Review notes do not measure file coverage; do not add reviewed-surface tables or file-coverage claims to the report. Omit host-owned target/scope metadata, `reviewState.inventoryStrategy`, `reviewState.receiptRefs`, and each active finding's `findingId`, `occurrenceId` and `fingerprints` from semantic drafts. SDK-authored canonical files follow `scan-contract.md` and the SDK's supplied metadata.

A Standard parent can link a validated path to a grouped finding. Set the duplicate surface’s `disposition` to `rejected` and its `candidateId` to the duplicate ID. Set `groupedFinding.candidateId` to the surviving finding's `provenance.candidateId` and `groupedFinding.summaryExcerpt` to the exact text in its summary that explains the duplicate's trigger and effect. The draft writer checks the reference after combining checkpoints. It cannot judge whether the excerpt proves the path. If the summary changes, update the surface by ID with the new excerpt. If the evidence changes, replace the disposition with a reason or reopen the lead. For file handoffs and workers, compare each grouped path to the actual summary yourself.

For compact diff candidates, map recorded outcomes in this order:

1. Validation `reportable` and attack-path `reportable`: finding, with its distinct instance and all relevant locations.
2. Either phase `deferred`: `needs_follow_up` surface and deferred work with the proof gap.
3. Validation `not_applicable`: `not_applicable` coverage.
4. Validation `suppressed` or attack-path `ignore`: `rejected` coverage.

A missing required phase record remains unresolved with its available evidence. Do not add another reconciliation pass or duplicate phase receipts. When an SDK/legacy caller supplies ledgers, preserve their candidate traceability and outcomes; do not drop an exact seed because a same-family neighbor survived.

## Optional Documents

Detailed vulnerability writeups and hardening proposals are derived, unsealed outputs, not prerequisites for completing a scan. When produced within a running scan, record `finding.writeup.reportPath` as `findings/<slug>/<slug>.md` and `scan.hardening.portfolioPath` as `hardening/hardening.md`. The renderer supplies their links and presentation. Do not add them to the canonical seal or infer that design guidance fixes a finding. Later requests use standalone collections under `artifact-storage.md` rather than editing sealed results.

## Errors And Recovery

An MCP `-32602` or `isError: true` input-validation rejection makes no draft write. Correct the rejected fields in the same draft, preserving valid evidence and pending work, then resubmit. Do not repeat an unchanged failing request or blindly retry an ambiguous transport/write failure.

For a required phase, artifact, or completion failure, preserve and report the actual diagnostic. Resolve a recoverable cause when the tool's state makes retry safe. Do not claim a final report, a no-findings conclusion, or a successful structured result while completion remains unresolved. Preserve the durable scan for continuation when assembly is blocked. Do not resubmit an accepted final draft or repeat successful completion. If a later save reopens a Standard draft, review the newly pending work and submit an updated final draft once the review finishes.

On explicit cancellation, stop additional model work. Use retained results and exports, distinguishing validated findings from pending candidates and recording incomplete scope. A stopped scan with no findings is not a clean-scan conclusion.

### Historical findings and coverage in workbench Standard and diff drafts

The plugins bundled in `npm-v0.1.32` through `npm-v0.6.0` preserve the saved `identity` of an unambiguously matched finding when a revision omits it. Supplying a different anchor can leave both findings active. These releases have no supported operation to supersede the old identity. In 0.1.32, updating a surface by its generated ID can also leave both dispositions active if the original checkpoint omitted the ID.

On builds containing `e6c7b28` (after `npm-v0.6.0`), first establish the corrected `identity` from independent evidence. Use this procedure only if no checkpoint has already saved the corrected identity alongside the original. If both identities are active, leave the scan unsealed and report the conflict. [Finding recovery change #1310](https://github.com/openai/codex-security/pull/1310)

Submit the revision with its corrected identity through `record_codex_security_scan_draft` with `complete: false`. Put each distinct prior version directly in the revision's `provenance.previousFindings` array. Copy the full saved finding, including its identity, evidence and provenance, omitting only its own `provenance.previousFindings`. The workbench restores nested history for each unambiguous match. Before submitting the final draft, verify in `findings.json` that only the corrected identity is active for this finding, its prior versions are in its history, and other findings are intact. Check independently pending work in the unsealed `scan-manifest.json` under `scan.reviewState`, or in `coverage.json` if the manifest references it.

A finding or a `rejected` or `not_applicable` disposition for the same candidate can resolve a `needs_follow_up` surface. To close a generic task, submit its saved ID and completion reason in `reviewState.resolvedDeferred`. Older draft tools used `coverage.resolvedDeferred` beginning in `npm-v0.2.0`. Omission alone does not retire a surface or explicit exclusion. There is no general operation to remove either entry by request or to migrate a copy of a 0.1.32 scan for these corrections. If the required correction is unsupported or still absent from the saved result, leave the scan unsealed, preserve its checkpoints and outstanding work, and report which entry still needs correction.

## Response

Link the generated `report.md` as the primary readable result. Mention material limitations and specific follow-up work; offer export, patching, or tracking only when relevant to the request. Do not initiate additional external actions or scans without authorization.

After completion, report the latest `usage.totalTokens`, `usage.inputTokens` (including cached input), and `usage.cachedInputTokens`. If `usage.completion.finalized` is `false`, leave the total to the host, which includes this final turn; do not quote preliminary counts as final or as a lower bound. Otherwise label partial coverage as "at least X tokens; some usage unavailable" and explain its warnings. If usage is unavailable, say so instead of reporting zero. Retain any separate cost estimate.

Include `byRole` when present and use `window` and `tokensUpdatedAt` to describe the measured period. For account allowance, quote the latest `accountRateLimits` observation and its `observedAt`; identify weekly limits by window duration. These account-wide readings may include other work, saved readings are historical, and absent readings or null windows mean allowance was not observed. Do not convert between tokens, estimated API cost, and subscription allowance or modify sealed artifacts to add this metadata.
