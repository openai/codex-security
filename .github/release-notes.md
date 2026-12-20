<!-- release-version: 0.15.0 -->

<!-- release-section: highlights:start -->

## Highlights

Codex Security now runs scans and manages saved results in Node.js. The bundled CLI, SDK and plugin no longer need Python. External plugins may still require it. Check the new Node.js requirements below before upgrading.

- **Investigate scanner results.** Run [`cs scan . --leads ../results.sarif`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/lead-scans.md#use-a-sarif-report) to investigate a SARIF report from the same commit. With `--leads` alone, the scan focuses on those results and skips general review and threat modeling.
- **Check dependency reachability.** Run [`cs scan . --include-dependencies`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/dependency-scans.md) to add dependency review to a Standard scan. A reviewer traces calls from your application into affected package versions when source is available. Check `report.md` for matches skipped because source was missing.
- **Follow attack chains.** The lead reviewer checks whether one issue enables another. A CVE and its OSV aliases count as one issue. When a chain changes the severity of an existing finding, the [combined report](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/lead-scans.md#read-the-combined-report) keeps the chain’s impact, validation and suggested fix alongside links to the affected findings.
- **See findings as a scan runs.** Local Standard and Diff scans show reviewed findings at accepted checkpoints. Deep Scan shows them as the coordinator merges completed passes. Follow a finding ID through revisions or withdrawals and use the completed report for the final assessment.
- **Review results offline.** Run `cs export --scan SCAN_ID --export-format html` to create a self-contained `findings.html` with locations, remediation, warnings and deferred work.

<details>
<summary>Recovery, integrations and SDK updates</summary>

- **Interrupted scans.** Standard and Deep scans retain more reviewed work across interruptions and retries. If a Deep Scan exceeds its cost limit, check [the saved results](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#progress-and-cost) for accepted findings and deferred work. The scan still reports failure and exits with code 2.
- **Imports and exports.** Import [ModelScan JSON reports](https://github.com/openai/codex-security/blob/npm-v0.15.0/docs/scanner-imports/modelscan.md) into the local workbench or [export selected HackerOne reports](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/cli.md#export-selected-hackerone-reports) to a private JSON file.
- **TypeScript SDK.** Set `model` and `reasoningEffort` per [`validate()` call](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/sdk.md#validate-an-existing-finding). Use `onMeasurement` for cumulative usage, including partial measurements, and `onCost` for the final estimate when usage is complete and pricing is available.

</details>

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

- **Update Node.js before installing.** The [CLI and SDK](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/README.md#install) now require **22.22.2 or later in 22.x**, **24.15.0 or later in 24.x**, or **26.x**. If you use an earlier 22.x or 24.x release supported by 0.14.1, update developer machines and CI images first.
- **Check custom SQLite runtimes.** The plugin’s [snapshot helper](https://github.com/openai/codex-security/blob/npm-v0.15.0/plugins/codex-security/mcp-app/TESTING.md#sqlite-snapshots) now requires the native `backup()` function from `node:sqlite`. The `VACUUM INTO` fallback has been removed. If you set `CODEX_MCP_NODE_PATH`, point it to a Node.js executable with that function. On Node.js 22, use a UTF-8 destination path for snapshots.
- **Keep your scan history.** On Windows, let active scans finish before upgrading. The Node.js workbench can read completed scans saved by the Python workbench, but it cannot rejoin a scan that was still running. Keep the existing state directory and open the same checkout. Run `cs scans list .` and `cs findings list .` to check your history.
- **Update investigation settings.** For `cs validate`, rename the deprecated top-level `exploitability` key to [`validation`](https://github.com/openai/codex-security/blob/npm-v0.15.0/sdk/typescript/docs/validation.md#set-the-scope-and-evidence-sources). The old key still works with a warning. Files with both keys are rejected. Leave `scan.validation` in place for saved-finding providers.
- **Update saved multipass prompts.** If you used `$codex-security:patch-multipass` in a development build, switch to [`$codex-security:fix-finding-multipass`](https://github.com/openai/codex-security/blob/npm-v0.15.0/plugins/codex-security/skills/fix-finding-multipass/SKILL.md). The skill returns a reviewed diff and leaves your checkout unchanged.

<!-- release-section: upgrades:end -->
