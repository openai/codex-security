<!-- release-version: 0.15.0 -->

<!-- release-section: highlights:start -->

## Highlights

The bundled CLI, SDK and plugin no longer require Python. Check the Node.js requirements below before upgrading.

- **Patching.** [Multi-pass mode](https://github.com/openai/codex-security/blob/npm-v0.15.0/docs/multi-pass.md) reviews and revises patches to help catch fixes that leave the vulnerability open or break existing behavior. Expect it to use more tokens than Standard, which remains the default.
- **Dependency alerts.** Standard scans can check whether an attacker could reach vulnerable dependency code through your application. Use `--include-dependencies` in the CLI or turn on **Dependencies** in Codex Desktop. The review takes extra model turns and skips matches without readable source by default. [Check coverage](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/dependency-scans.md#check-coverage) in `report.md`.
- **Attack chains.** Standard, Diff and Deep scans now check by default whether one finding makes another exploitable. This can change the reported severity and add to scan time and cost. To skip this check in code scans, use `--no-chaining` or set `chaining: false` in the SDK.
- **Findings during a scan.** Local Standard, Diff and Deep scans report findings as work completes. Findings can change or be withdrawn. If Deep Scan reaches its cost limit, it exits with code 2 and [reports the findings so far and what remains unchecked](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#progress-and-cost).

<details>
<summary>Patch review and token use</summary>

- On a clean checkout, `cs patch finding.md --mode multi-pass` applies a patch if it passes model review. The [plugin skill](https://github.com/openai/codex-security/blob/npm-v0.15.0/plugins/codex-security/skills/fix-finding-multipass/SKILL.md) returns a diff and leaves your files unchanged. Review and test the result before merging.
- Before opening a PR, Standard may use one extra model turn per batch to verify the code that will be published. Multi-pass rechecks earlier fixes after the last patch, or all fixes if local edits are omitted. Each recheck takes one turn. If verification fails or is inconclusive, the CLI keeps your local edits and skips the PR.

</details>

<details>
<summary>Scan coverage and evidence</summary>

- Standard and Deep scans consider access rules in platform configuration or metadata, even when application code doesn’t refer to those rules. Deep Scan retries retain earlier findings and evidence.
- For dependencies outside the checkout, use `--dependency-source`. To stop when source is missing, use `--on-lead-resolution-failure=fail`. Dependency matching fixes cover pnpm lockfiles, Maven versions and OSV version ranges.
- With a [SARIF report](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/lead-scans.md#use-a-sarif-report) from the same commit, `cs scan . --leads ../results.sarif` reviews only those alerts. Add `--include-dependencies` to include a Standard scan. HTML and SARIF reports flag incomplete reviews and unknown import coverage.
- With `--include-dependencies`, a dependency match with readable source and a second distinct lead trigger a separate CLI review for chains. That review and any duplicate check count toward `--max-cost`. [`$chain-findings`](https://github.com/openai/codex-security/blob/npm-v0.15.0/plugins/codex-security/skills/chain-findings/SKILL.md) can also review existing findings.
- Each step in a [SARIF chain](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/lead-scans.md#check-for-chains) needs its own citation. Where the alert identifies usable source lines, the evidence must overlap them. Reviewers must correct references to missing files or out-of-range lines. The overlap rule doesn’t apply to OSV package inventories. A CVE and its known OSV aliases count as one issue. Older exports may list them separately.

</details>

<details>
<summary>Reports, imports and SDK changes</summary>

- `cs findings list --scan SCAN_ID` includes closed findings. `cs export --scan SCAN_ID --export-format html` saves a report for offline review. SDK clients can use `scanId` and `cursor` to skip duplicate `onFindingUpdate` events on resume.
- Scanner imports support [ModelScan JSON](https://github.com/openai/codex-security/blob/npm-v0.15.0/docs/scanner-imports/modelscan.md) and group Trivy and Grype packages by advisory. The CLI can [export selected HackerOne reports](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#export-selected-hackerone-reports) to a private file.
- [`cs patch run`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#coordinate-a-resumable-patch) supports resuming a patch review. [`cs validate session`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/validation-session.md) no longer requires an opt-in. It remains experimental and marks reports `not_reviewed`.
- SDK [`validate()`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/sdk.md#validate-an-existing-finding) accepts `model` and `reasoningEffort` per call. `onMeasurement` reports cumulative usage. `onCost` reports an estimate when usage and pricing are available.

</details>

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

[Supported Node.js versions](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/README.md#install) are **22.22.2 or later in 22.x, 24.15.0 or later in 24.x, or 26.x**. Check `node --version` locally and in CI.

- **Custom plugins.** Migrate to the [Node.js workbench protocol](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/sdk.md#custom-plugins) or use the bundled plugin. `--python` and `pythonPath` no longer select a runtime. Keep their original values when verifying saved settings.
- **Custom runtimes.** If you set `CODEX_MCP_NODE_PATH`, the runtime must support [native SQLite backup](https://github.com/openai/codex-security/blob/npm-v0.15.0/plugins/codex-security/mcp-app/TESTING.md#sqlite-snapshots). Node.js 22 also requires UTF-8 snapshot paths.
- **Windows.** Let active scans finish before upgrading. Keep the state directory and use the same checkout to rejoin a saved Standard scan or retrieve a pending Deep Scan report. Relative directory symlinks and absolute file symlinks can make an unchanged checkout appear modified. If this happens, start a new scan.
- **Deep Scan on Windows.** Workers with sensitive settings now need Windows PowerShell and a filesystem that supports access controls for `CODEX_HOME`. If startup is interrupted, a temporary profile may still contain credentials. Stop all scans using that directory before [removing leftover worker profiles](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#runtime-configuration-and-worker-limits).
- **Saved prompts.** Replace the development skill name `$codex-security:patch-multipass` with `$codex-security:fix-finding-multipass`.

<details>
<summary>CI, saved scans and configuration</summary>

- **Hosted scans.** Repository and path scans can [finish with a warning](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/hosted-scans.md#wire-contract) if files change while `HEAD` stays the same. Keep the checkout clean and unchanged for commit-specific results. Committed Diff scans still require a clean checkout.
- **GitHub Action.** All active `origin` fetch URLs must identify the triggering repository. GitHub’s Latest release points to the Action. For standalone CLI downloads, use `npm-v0.15.0`.
- **Validation scripts.** Rename the top-level `exploitability` key to `validation`. The old key still works with a warning. Leave `scan.validation` unchanged. The [HTML filename](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/validation.md#read-a-report) for `cs validate` changes from `exploitability_report_*.html` to `validation_report_*.html`.
- **Saved scans.** To resume Deep Scan, keep the recorded instructions and model catalogs unchanged at their original paths. Start a new bulk campaign if the SARIF input changed or its hash wasn’t saved. Findings with non-Latin titles may get new IDs on rescan. Check whether earlier dismissals still apply.
- **Git checkouts.** Multi-pass respects `core.autocrlf` and compares LFS pointers without replacing local assets. With `--create-pr`, initialized submodules must match their pinned commits and contain no local changes or extra files, even ignored ones.
- **Provider settings.** For the OpenRouter and Fireworks presets, move custom endpoints and credentials from project files to a [native Codex profile](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#openai-credentials).
- **Worker permissions.** Local scans reject the `untrusted` approval policy. Deep Scan stops if it can’t read [managed requirements](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/sdk.md#local-security-model) or they allow neither `never` nor `on-request` with the `user` reviewer. Unattended approval requests are denied.

</details>

<!-- release-section: upgrades:end -->
