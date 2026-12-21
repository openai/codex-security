<!-- release-version: 0.15.0 -->

<!-- release-section: highlights:start -->

## Highlights

Codex Security 0.15.0 checks whether one vulnerability enables another. You can also trace scanner alerts through your code and ask three independent reviewers to evaluate a proposed fix.

**The bundled CLI, SDK and plugin no longer require Python.** You’ll need Node.js 22.22.2+ in 22.x, 24.15.0+ in 24.x, or 26.x.

- **Follow attack chains.** Standard scans, Diff scans and Deep Scan workers now check by default whether one finding gives an attacker the access needed to exploit another. This review can increase scan time and model usage. To skip it, pass `--no-chaining` or set `chaining: false` in the SDK. Scans still validate individual findings and review chains in SARIF and dependency leads.
- **Check access rules.** Standard and Deep scans now examine permissions that a platform enforces through configuration or metadata, even when application code never references the rule. They check who can access which resources after other controls apply.
- **Investigate scanner alerts.** Run [`cs scan . --leads ../results.sarif`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/lead-scans.md#use-a-sarif-report) with a report from the same commit. On its own, `--leads` skips general code review and threat modeling. Add [`--include-dependencies`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/dependency-scans.md) to run Standard too and trace calls into affected packages. You can use this flag without a SARIF file.
- **Get an independently reviewed patch.** Run [`cs patch finding.md --mode multi-pass`](https://github.com/openai/codex-security/blob/npm-v0.15.0/docs/multi-pass.md) from a clean Git checkout. Three reviewers check each candidate for completeness, behavior and maintainability. The CLI applies the best qualifying patch. To get a diff and leave the checkout unchanged, use the [multipass plugin skill](https://github.com/openai/codex-security/blob/npm-v0.15.0/plugins/codex-security/skills/fix-finding-multipass/SKILL.md). Standard remains the default for `cs patch` and the only mode for `cs scan --patch`.
- **Follow findings during and after a scan.** Local Standard and Diff scans show reviewed findings at checkpoints. Deep Scan shows them as completed passes are merged. [Browse a saved scan](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#scan-history-and-reruns) with `cs findings list --scan SCAN_ID`, or run `cs export --scan SCAN_ID --export-format html` for a self-contained `findings.html` with remediation, warnings and deferred work.

<details>
<summary>How scans check evidence and recover findings</summary>

- **Review chains in scanner results.** The lead reviewer checks whether one issue enables another. Each chain step with usable SARIF source locations requires code evidence overlapping at least one of them. OSV package inventory locations are exempt. For chains with source locations, correct references to missing files or lines beyond the end of a readable file. A CVE and its known aliases count as one issue. New SARIF exports preserve alias groups from OSV-Scanner. Older exports may list the IDs separately. When a chain changes the severity of an existing finding, the [combined report](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/lead-scans.md#read-the-combined-report) keeps the chain’s impact, validation and suggested fix alongside links to the affected findings.
- **Dependency coverage.** Check `report.md` for missing source or unavailable OSV archives. Desktop keeps matches from ecosystems it finished checking. Rejoin to retry canceled preparation, or start a new scan to retry a recorded download failure. Matching now handles pnpm environment records, out-of-order OSV intervals, Maven qualifiers and mixed PyPI release and Git ranges. Check a fork’s source if it keeps the upstream version.
- **Interrupted scans.** Standard and Deep scans retain more reviewed work. Deep Scan recovers selected findings and tasks from earlier checkpoints and keeps the original evidence if a retry reuses a filename. When Deep Scan exceeds its cost limit, it still exits with code 2. Check the [saved report](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#progress-and-cost) for accepted findings and deferred work.
- **Finding history.** A withdrawn finding can reappear if the evidence for rejecting it is lost. Use the completed report for the final assessment. After rescanning, check dismissals for findings with non-Latin titles that now have distinct IDs.

</details>

<details>
<summary>Model usage and checks before opening a patch PR</summary>

- **Dependency review.** With `--include-dependencies`, two distinct leads including a dependency match with readable source trigger [another review session](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/lead-scans.md#check-for-chains). Checking for duplicate findings can add a second session. Both count toward `--max-cost`.
- **Standard patches.** Before opening a PR, the CLI rechecks findings if the code to publish differs from the reviewed code. Ignored files or populated submodules can trigger a recheck of every finding. Allow one extra model turn per batch.
- **Multi-pass patches.** After the last accepted patch, the CLI rechecks earlier fixes. If a saved-scan PR omits local edits, it rechecks every fix against the code to publish. Allow one extra model turn per finding rechecked. In either patch mode, failed or inconclusive verification blocks the PR and leaves local edits in place.
- **Git checkouts.** [Multi-pass](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#choose-a-patch-mode) honors `core.autocrlf`. Publication reviewers see standard Git LFS pointers, and the local assets stay intact. For `--create-pr`, check out the pinned commit in each initialized submodule, including nested ones. Move local edits and extra files, even ignored files, outside those submodules.

</details>

<details>
<summary>Agent workflows, imports and TypeScript SDK</summary>

- **Your own agents.** Use [`cs patch run skill`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#coordinate-a-resumable-patch) to coordinate a resumable patch and export the reviewed diff. Experimental [`cs validate session`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/validation-session.md) commands are available without an opt-in. Your agent runs the investigation. Session reports do not include an independent review.
- **Scanner reports.** Import [ModelScan JSON](https://github.com/openai/codex-security/blob/npm-v0.15.0/docs/scanner-imports/modelscan.md) or [export selected HackerOne reports](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#export-selected-hackerone-reports) to a private JSON file. Empty ModelScan reports need evidence of scanned files. HTML and SARIF warn about unknown coverage and interrupted lead reviews, even with zero findings.
- **Validation in the SDK.** Set `model` and `reasoningEffort` per [`validate()` call](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/sdk.md#validate-an-existing-finding). Use `onMeasurement` for cumulative usage, including partial measurements, and `onCost` for the final estimate when usage is complete and pricing is available.

</details>

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

- **Node.js.** The [CLI and SDK](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/README.md#install) require **22.22.2 or later in 22.x**, **24.15.0 or later in 24.x**, or **26.x**. Update older developer and CI runtimes before installing.
- **Custom plugins.** If you use `--plugin-path` or `pluginPath`, switch to the bundled plugin or update yours to the [Node.js workbench protocol](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/sdk.md#custom-plugins). External plugins may still need Python. `--python` and `pythonPath` no longer select a runtime. Keep their original values when verifying saved settings for an older workflow or bulk scan.
- **SQLite snapshots.** If you set `CODEX_MCP_NODE_PATH`, choose a Node.js executable with [native `node:sqlite` backup](https://github.com/openai/codex-security/blob/npm-v0.15.0/plugins/codex-security/mcp-app/TESTING.md#sqlite-snapshots). The `VACUUM INTO` fallback is gone. On Node.js 22, use a UTF-8 destination path.
- **Windows scan history.** Let active scans finish. Keep the state directory and reopen the same checkout to rejoin a saved Standard scan or retrieve a pending Deep Scan report. Check `cs scans list .` and `cs findings list .`. If an unchanged checkout with a relative directory symlink or an absolute file symlink is reported as changed, start a new scan.
- **Validation scripts.** Rename the top-level `exploitability` project key to [`validation`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/validation.md#set-the-scope-and-evidence-sources). The old key warns, and setting both is an error. Keep `scan.validation` for saved-finding providers. For `cs validate --format html`, change filename patterns from `exploitability_report_*.html` to `validation_report_*.html`. Set [`--format html --report-file ../review.html`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/validation.md#read-a-report) to choose a new file outside the checkout.
- **Saved multipass prompts.** If you used `$codex-security:patch-multipass` in a development build, switch to [`$codex-security:fix-finding-multipass`](https://github.com/openai/codex-security/blob/npm-v0.15.0/plugins/codex-security/skills/fix-finding-multipass/SKILL.md).
- **Resuming Deep Scan.** If you configured `model_instructions_file`, `experimental_compact_prompt_file` or `model_catalog_json`, keep each recorded file at its original path with its original contents. Start a new scan if you move one.
- **Bulk scans.** Keep supplied SARIF files available and unchanged. Use a new campaign output directory if a file changes or an earlier campaign did not record its hash.
- **GitHub Action.** Every active fetch URL for `origin` must identify the repository that triggered the workflow.
- **Managed workers.** Local scans reject the retired `untrusted` approval policy. Deep Scan stops if it cannot read the [managed requirements](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/sdk.md#local-security-model) or they allow neither `never` nor `on-request` with the `user` reviewer. Unattended user approval requests are denied.

<!-- release-section: upgrades:end -->
