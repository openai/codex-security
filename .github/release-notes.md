<!-- release-version: 0.12.1 -->

<!-- release-section: highlights:start -->

## Highlights

Codex Security 0.12.1 fixes diff scans that could stop before Git listed the changed files. The plugin uses Node’s filesystem APIs to prepare scans and open saved reports, so these operations work when a desktop runtime blocks native add-ons.

- **OpenAI scan defaults.** New scans use `gpt-6.1-sol` with `high` reasoning effort in the CLI, SDK, and GitHub Action. To keep the previous settings, pass `--model gpt-5.6-sol --effort xhigh` or set the equivalent SDK or Action inputs. [Scan settings](https://github.com/openai/codex-security/blob/npm-v0.12.1/sdk/typescript/docs/cli.md#runtime-configuration-and-worker-limits)
- **Dependency investigations.** The experimental `cs exploitability check` combines evidence from your checkout and optional captured call stacks into one independently reviewed result per vulnerability. The report lists the supporting calls and open questions. A hosted agent can use the instructions from `cs exploitability run skill` to submit its own assessment. The report records its review status as `not_reviewed`. [Investigation guide](https://github.com/openai/codex-security/blob/npm-v0.12.1/sdk/typescript/docs/dependency-exploitability.md)
- **Hosted scans.** Run `cs scan --diff REF --host` against a clean checkout of the head commit. Hosts can specify a base commit with `baseRevision` and exclude files or directories with `scope.excludePaths`. Upgrade the hosted CLI before sending the new fields. [Hosted scan protocol](https://github.com/openai/codex-security/blob/npm-v0.12.1/sdk/typescript/docs/hosted-scans.md#wire-contract)

<details>
<summary>More changes to scans and findings</summary>

- Hosted Standard scans can save drafts through the bundled MCP server while the executor is running. Give only the intended executor access to its dedicated server and supply its thread ID in request metadata.
- `cs scans show` distinguishes files in scope from completed review tasks and lists deferred paths with their recorded reasons.
- The plugin asks whether to rejoin an active Deep Scan or start another. Resumed scans receive saved reviewer feedback.
- Scan scripts requesting JSON or JSONL receive structured argument errors on stdout, including failures before a scan starts.
- Import a Tenzai Test export with `cs publish findings` to keep its identity and runtime evidence in the local workbench. [Import guide](https://github.com/openai/codex-security/blob/npm-v0.12.1/docs/scanner-imports/tenzai.md)

</details>

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

- **Windows storage permissions.** The CLI and SDK now rely on the permissions of your state and scan output directories. Before upgrading, check that only trusted accounts can access those directories. Read access can expose saved tokens and findings. Write access allows changes to staged plugin code and saved reports. [Scan permissions](https://github.com/openai/codex-security/blob/npm-v0.12.1/SECURITY.md#scan-permissions)
- **Scan manifest readers.** Read the completion timestamp from `scan.completedAt`. Update schemas and validators that require `scan.sealedAt` before upgrading the writer. The new reader accepts existing saved scans.
- **Cheaper Inference.** The built-in `cheaperinference` preset has been removed. Select another provider and its model, or configure a custom provider profile for your endpoint. [Provider setup](https://github.com/openai/codex-security/blob/npm-v0.12.1/sdk/typescript/docs/cli.md#native-command-authentication-and-other-providers)
- **Experimental stack captures and reports.** Convert captures to `codex-security.stacks/v2` and supply them with `--analyzer-input stacks=PATH`. The `--sources` and `--sinks` flags now select function names. Update JSON readers for the version 3 report and read each verdict from `vulnerabilities[].result.verdict` when a result is available. [Capture format](https://github.com/openai/codex-security/blob/npm-v0.12.1/sdk/typescript/docs/dependency-exploitability.md#captured-stacks) · [JSON report](https://github.com/openai/codex-security/blob/npm-v0.12.1/sdk/typescript/docs/dependency-exploitability.md#find-results-in-json)

<!-- release-section: upgrades:end -->
