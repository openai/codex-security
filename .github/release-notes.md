<!-- release-version: 0.13.0 -->

<!-- release-section: highlights:start -->

## Highlights

**Daybreak Blue is now the default when available.** With bundled Codex and the built-in OpenAI provider, Codex Security 0.13.0 automatically selects Daybreak Blue when your model and credentials support it. Standard is the fallback when available. You can still [choose a program explicitly](https://github.com/openai/codex-security/blob/npm-v0.13.0/sdk/typescript/docs/cli.md#select-a-cyber-access-program).

- **Dependency investigations (experimental).** Can your application reach vulnerable code in a dependency? [Investigate a CVE or package](https://github.com/openai/codex-security/blob/npm-v0.13.0/sdk/typescript/docs/dependency-exploitability.md#quickstart) with `cs exploitability check` after setting `CODEX_SECURITY_ENABLE_DEPENDENCY_EXPLOITABILITY=1`. Trace calls from your code to the affected function and add runtime stack captures to see which workloads made those calls. The report brings together the verdict, supporting evidence and open questions for each vulnerability.
- **Container migration (experimental).** Test a replacement image before switching. [Compare two images](https://github.com/openai/codex-security/blob/npm-v0.13.0/sdk/typescript/docs/cli.md#experimental-container-migration) in a disposable Linux Docker environment to check startup, verify that data survives replacement and confirm the service runs with the expected non-root user and group. Run `codex-security optimize-container --experimental --skill` to get started.

This release also fixes issues with scan recovery, cost estimates, patch verification and GitHub Actions. Scan summaries now show deferred reviews when available. Findings must cite a location in scope, and diff scans must cite a changed file.

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

- **Cyber access programs.** To keep using Standard, pass `--cyber-access-program standard` to `scan` or `scan-components`. For `bulk-scan`, set `scan.cyber_access_program` to `standard`. In the SDK, set `cyberAccessProgram` to `"standard"`. If catalog metadata is missing, automatic selection warns and requests Standard. If only Red is available, the scan stops before inference.
- **Patch model.** With the built-in OpenAI provider, the CLI now prefers `gpt-6.2-astra` for compatible patch tasks. Discovery and validation keep their usual models. Use `--model` to [pin a model](https://github.com/openai/codex-security/blob/npm-v0.13.0/sdk/typescript/docs/cli.md#choose-a-patch-model).
- **Working-tree scans.** `--working-tree` now includes untracked nested Git repositories. Use `--exclude-path` to omit directories. Keep scan state and output outside enclosing Git worktrees.
- **GitHub Actions and SARIF.** Install [runner tools](https://github.com/openai/codex-security/blob/npm-v0.13.0/github-action/README.md#runtime) outside the checkout. Read scan IDs from `runs[].properties.codexSecurityScanId` so workflows can set their own upload category. Fall back to `runs[].automationDetails.id` for older, unmodified exports.
- **Experimental dependency investigations.** Finish or export existing investigations with the CLI that created them. Start new investigations with a fresh `--state` path. Update [version 4 report readers](https://github.com/openai/codex-security/blob/npm-v0.13.0/sdk/typescript/docs/dependency-exploitability.md#find-results-in-json) and [hosted integrations](https://github.com/openai/codex-security/blob/npm-v0.13.0/sdk/typescript/docs/dependency-exploitability.md#integrate-with-a-hosted-agent-platform) as described below.

<details>
<summary>Dependency report and hosted integration changes</summary>

- Replace `analyses[].coverage.observations[].assessmentId` lookups with `analyses[].coverage.observations.ids[]`. Match each ID to `observationId` on a finding or coverage disposition.
- When `audit.usage.cache_write_input_tokens_reported` is `false`, treat `cache_write_input_tokens` as a lower bound.
- Pass a CVE ID to `run init <subject>` or supply a package such as `npm:sample-codec` with `--vuln-description`. Remove `cve` and `hypothesis` from JSON input.
- Read `report` from `run draft` and `run finalize` JSON responses. These no longer include `attributions`. Use the `receiptId` from `run record-evidence` with `run read-evidence` to retrieve evidence.
- For `--progress-events`, consume `stage`, `reviewed`, `report_ready` and `finished`. The CLI no longer emits `activity_started` or `activity_finished`.

</details>

<!-- release-section: upgrades:end -->
