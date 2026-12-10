<!-- release-version: 0.13.0 -->

<!-- release-section: highlights:start -->

## Highlights

Codex Security 0.13.0 makes incomplete review work more visible. Check the upgrade notes before automating scans or reading exported reports.

- **Deferred reviews.** Scan summaries, Markdown and SARIF reports, and the GitHub Action show deferred review counts when recorded. Workflows can read `deferred-count` independently of the finding count. An empty output means the count is unavailable.
- **Deep Scan.** The Markdown summary distinguishes groups of related findings from individual reports. Resumed scans retain earlier warnings and show the effective cost limit.
- **Scan history.** Distinguish same-named checkouts and identify partial findings retained after a scan stopped.
- **Authentication.** Use `codex-security login status --json` to inspect the current CLI environment. For a specific scan, run `codex-security scan --dry-run --json` with the same target, provider, authentication options and project configuration.
- **GitHub Actions.** Use `cli-version` to record which CLI ran. The [split SARIF example](https://github.com/openai/codex-security/blob/npm-v0.13.0/github-action/examples/split-sarif.yml) shows how to publish from a separate job.
- **Experimental container comparison.** Use `codex-security optimize-container --experimental --skill` to plan a comparison of application images in a disposable Docker environment. The checks cover startup, persistent state after replacement, and the runtime user.

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

- **Cyber access programs.** Scans with bundled Codex and the built-in OpenAI provider now prefer Daybreak Blue, then Standard. If catalog metadata is unavailable, automatic selection warns and requests Standard. If only Red is available, the scan stops before inference. To require a program, use `--cyber-access-program` for `scan` and `scan-components`, the project setting `scan.cyber_access_program` for `bulk-scan`, or `cyberAccessProgram` in the SDK. Choose `standard`, `daybreak_blue`, or `daybreak_red`. [Selection and overrides](https://github.com/openai/codex-security/blob/npm-v0.13.0/sdk/typescript/docs/cli.md#select-a-cyber-access-program)
- **SARIF readers.** Read the scan ID from `runs[].properties.codexSecurityScanId`. Fall back to `runs[].automationDetails.id` for older, unmodified exports. New reports leave automation details free for the workflow's upload category.
- **Experimental dependency investigations.** Finish and export existing investigations with the CLI version that created them. Start a new `--state` file for 0.13.0. Update version 3 report readers to use `vulnerabilities[].result` in version 4. Blocked or pending entries have a null result. [Report format](https://github.com/openai/codex-security/blob/npm-v0.13.0/sdk/typescript/docs/dependency-exploitability.md#find-results-in-json)
- **Hosted investigation inputs.** Regenerate v2 stack catalogs without the old `sha256` field in `sinks.json` → `advisoryDetails[]`. Omit `kind: "runtime"` when submitting `run record-evidence` requests. [Hosted investigation guide](https://github.com/openai/codex-security/blob/npm-v0.13.0/sdk/typescript/docs/dependency-exploitability.md#integrate-with-a-hosted-agent-platform)

<!-- release-section: upgrades:end -->
