<!-- release-version: 0.15.0 -->

<!-- release-section: highlights:start -->

## Highlights

You can now run the bundled CLI, SDK and plugin without Python. This release adds dependency review to Standard scans and introduces multi-pass patching.

### Check whether a dependency alert affects your application

`cs dependency alerts` tells you which package versions have known vulnerabilities. Now a Standard scan can trace whether an attacker can reach the affected code through your application. Turn on **Dependencies** in Codex Desktop or use the CLI.

```sh
cs scan . --include-dependencies
```

[Check coverage](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/dependency-scans.md#check-coverage) in `report.md`. By default, the scan skips matches without source. Pass `--on-lead-resolution-failure=fail` to stop instead. Use `--dependency-source ../.venv` for packages installed outside the checkout.

If you have a [SARIF report](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/lead-scans.md#use-a-sarif-report) from the same commit, `cs scan . --leads ../results.sarif` investigates just those alerts. Add `--include-dependencies` to run Standard too.

### See how one finding enables another

If an upload lets an attacker replace a public key, a service that trusts that key could accept a package the attacker signed. Standard, Diff and Deep scans now look for chains like this by default. The report explains how the findings connect and whether their combined impact changes the severity.

Use [`$chain-findings`](https://github.com/openai/codex-security/blob/npm-v0.15.0/plugins/codex-security/skills/chain-findings/SKILL.md) to check findings you already have. To skip chain review in code scans, pass `--no-chaining` or set `chaining: false` in the SDK. SARIF and dependency leads get a separate review.

### Get three independent reviews of a patch

Run [multi-pass patching](https://github.com/openai/codex-security/blob/npm-v0.15.0/docs/multi-pass.md) from a clean Git checkout.

```sh
cs patch finding.md --mode multi-pass
```

Codex checks whether each patch fixes the issue, preserves behavior and is maintainable. The CLI refines one patch for up to three rounds and applies the highest-scoring version that passes review. Add `--candidates 2` to try two fixes in parallel. For a reviewed diff **without changing your files**, use [`$codex-security:fix-finding-multipass`](https://github.com/openai/codex-security/blob/npm-v0.15.0/plugins/codex-security/skills/fix-finding-multipass/SKILL.md) in Codex. Standard remains the CLI default.

### Review findings while a scan runs

Local Standard and Diff scans show findings at each accepted checkpoint. Deep Scan shows them as it combines results from completed passes. Findings can change or be withdrawn before the final report. If Deep Scan hits its cost limit, it exits with code 2, but you can still [read the accepted findings and see what work remains](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#progress-and-cost).

- `cs findings list --scan SCAN_ID` shows open and closed findings from one scan.
- `cs export --scan SCAN_ID --export-format html` saves a self-contained `findings.html` for offline review.
- In the SDK, `onFindingUpdate` delivers revisions and withdrawals. Use `scanId` and `cursor` together to skip duplicates on resume.

<details>
<summary>When scans and patches use extra model turns</summary>

- Chain review can increase scan time and cost. With `--include-dependencies`, a dependency match with readable source and a second distinct lead trigger an extra CLI session. Duplicate checks can add another. Both count toward `--max-cost`.
- Standard rechecks fixes before opening a PR if the code to publish differs from the code reviewed. Ignored files or populated submodules can also trigger a check. Allow one extra turn per batch.
- Multi-pass rechecks earlier fixes after the last accepted patch, or every fix if publication omits local edits. Each recheck takes one turn. In both modes, failed or inconclusive verification blocks the PR and preserves local edits.

</details>

<details>
<summary>Scan coverage, imports and SDK changes</summary>

- Standard and Deep scans check who can access a resource when a platform enforces permissions through configuration or metadata, even if the application never refers to the rule. Deep Scan retries retain earlier findings and evidence.
- [SARIF chains](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/lead-scans.md#check-for-chains) need overlapping source evidence for each step with a usable location. Reviewers must correct citations to missing files or out-of-range lines. OSV inventory locations are exempt. A CVE and its known aliases count as one issue. Older exports may list them separately.
- Dependency scans include project packages in two-document pnpm lockfiles and handle out-of-order OSV ranges, Maven qualifiers and mixed PyPI release and Git ranges. HTML and SARIF flag incomplete lead reviews and unknown import coverage.
- Import [ModelScan JSON](https://github.com/openai/codex-security/blob/npm-v0.15.0/docs/scanner-imports/modelscan.md), browse Trivy and Grype packages by advisory, or [export selected HackerOne reports](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#export-selected-hackerone-reports) to a private file.
- Agents can [resume patch reviews](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#coordinate-a-resumable-patch) with `cs patch run`. Experimental [`cs validate session`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/validation-session.md) no longer requires an opt-in. Session reports are marked `not_reviewed`.
- SDK [`validate()`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/sdk.md#validate-an-existing-finding) accepts `model` and `reasoningEffort` per call. `onMeasurement` reports cumulative usage. `onCost` reports the final estimate when usage and pricing are available.

</details>

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

**Check `node --version` locally and in CI before upgrading.** [Supported Node.js versions](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/README.md#install) are **22.22.2+ in 22.x, 24.15.0+ in 24.x, or 26.x**.

- **Custom plugins.** Update yours to the [Node.js workbench protocol](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/sdk.md#custom-plugins) or switch to the bundled plugin. `--python` and `pythonPath` no longer select a runtime. Keep the old values when verifying saved settings.
- **Custom runtimes.** If you set `CODEX_MCP_NODE_PATH`, choose a runtime with [native SQLite backup](https://github.com/openai/codex-security/blob/npm-v0.15.0/plugins/codex-security/mcp-app/TESTING.md#sqlite-snapshots). The `VACUUM INTO` fallback is gone. Node.js 22 needs UTF-8 snapshot paths.
- **Windows.** Let active scans finish before upgrading. Keep your state directory and reopen the same checkout to rejoin a saved Standard scan or retrieve a pending Deep Scan report. If a relative directory symlink or absolute file symlink makes an unchanged checkout appear modified, start a new scan.
- **Deep Scan on Windows.** Workers with sensitive settings now need Windows PowerShell and a filesystem that supports access controls for `CODEX_HOME`. If startup is interrupted, a temporary profile may still contain credentials. Stop all scans using that directory before [removing leftover worker profiles](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#runtime-configuration-and-worker-limits).
- **Saved prompts.** If you used `$codex-security:patch-multipass` in a development build, switch to `$codex-security:fix-finding-multipass`.

<details>
<summary>Changes for CI, saved scans and custom configurations</summary>

- **Hosted scans.** Repository and path scans can [complete with a warning](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/hosted-scans.md#wire-contract) if files change and `HEAD` still matches. For commit-specific results, keep the checkout clean and unchanged. Committed Diff scans still require a clean checkout.
- **GitHub Action.** All active `origin` fetch URLs must identify the triggering repository. GitHub’s Latest release points to the Action. Use `npm-v0.15.0` for standalone CLI downloads.
- **Validation scripts.** Rename the top-level `exploitability` key to `validation`. The old key still works with a warning. Keep `scan.validation`. Update [HTML filename patterns](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/validation.md#read-a-report) for `cs validate` from `exploitability_report_*.html` to `validation_report_*.html`, or pass `--format html --report-file ../review.html`.
- **Saved scans.** Keep recorded Deep Scan instructions and model catalogs at their original paths with their original contents. Start a new bulk campaign if a SARIF input changed or its hash wasn’t saved. A rescan may give non-Latin titles new finding IDs. Check their prior dismissals.
- **Git checkouts.** Multi-pass respects `core.autocrlf` and compares LFS pointers without replacing local assets. For `--create-pr`, keep initialized submodules at their pinned commits and move local changes and extra files, including ignored ones, outside them.
- **Provider settings.** For the OpenRouter or Fireworks preset, move custom endpoints and credentials out of project files and into a [native Codex profile](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#openai-credentials).
- **Worker permissions.** Local scans reject `untrusted`. Deep Scan stops if [managed requirements](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/sdk.md#local-security-model) are unreadable or allow neither `never` nor `on-request` with the `user` reviewer. Unattended approval requests are denied.

</details>

<!-- release-section: upgrades:end -->
