<!-- release-version: 0.13.0 -->

<!-- release-section: highlights:start -->

## Highlights

Codex Security 0.13.0 shows deferred review counts in scan summaries, Markdown and SARIF reports when available. Check the upgrade notes for changes to program selection, SARIF and dependency reports.

- **Deep Scan.** The Markdown summary distinguishes groups of related findings from individual reports. Resumed scans retain earlier warnings and show the effective cost limit.
- **Scan history.** Distinguish same-named checkouts and identify partial findings retained after a scan stopped.
- **Authentication.** Use `codex-security login status --json` to inspect the current CLI environment. For a specific scan, run `codex-security scan --dry-run --json` with the same target, provider, authentication options and project configuration.
- **GitHub Actions.** Read `cli-version` to see which CLI ran and `deferred-count` for the number of deferred reviews. An empty count means the data is unavailable. The [split SARIF example](https://github.com/openai/codex-security/blob/npm-v0.13.0/github-action/examples/split-sarif.yml) shows how to publish from a separate job.
- **Experimental container comparison.** Use `codex-security optimize-container --experimental --skill` to plan a comparison of application images in a disposable Docker environment. The checks cover startup, persistent state after replacement, and the runtime user.

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

- **Cyber access programs.** Scans with bundled Codex and the built-in OpenAI provider now prefer Daybreak Blue, then Standard. If catalog metadata is unavailable, automatic selection warns and requests Standard. If only Red is available, the scan stops before inference. To require a program, use `--cyber-access-program` for `scan` and `scan-components`, the project setting `scan.cyber_access_program` for `bulk-scan`, or `cyberAccessProgram` in the SDK. Choose `standard`, `daybreak_blue`, or `daybreak_red`. [Selection and overrides](https://github.com/openai/codex-security/blob/npm-v0.13.0/sdk/typescript/docs/cli.md#select-a-cyber-access-program)
- **SARIF readers.** Read the scan ID from `runs[].properties.codexSecurityScanId`. Fall back to `runs[].automationDetails.id` for older, unmodified exports. New reports leave automation details free for the workflow's upload category.
- **Experimental dependency investigations.** Finish and export existing investigations with the CLI version that created them. Start a new `--state` file for 0.13.0. Update version 3 report readers to use `vulnerabilities[].result` in version 4. Blocked or pending entries have a null result. [Report format](https://github.com/openai/codex-security/blob/npm-v0.13.0/sdk/typescript/docs/dependency-exploitability.md#find-results-in-json)
- **Hosted investigations.** Remove `cve` and `hypothesis` from the JSON metadata for `run init <subject> --json-stdin`. Pass a CVE ID as the subject or supply an ecosystem-qualified package such as `npm:sample-codec` with `--vuln-description`. In v2 stack catalogs, omit both `sha256` and `vulnerableFunctions` from each `advisoryDetails[]` entry in `sinks.json`. Omit `kind: "runtime"` from `run record-evidence` requests. [Hosted investigation guide](https://github.com/openai/codex-security/blob/npm-v0.13.0/sdk/typescript/docs/dependency-exploitability.md#integrate-with-a-hosted-agent-platform)

<!-- release-section: upgrades:end -->
