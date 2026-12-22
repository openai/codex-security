<!-- release-version: 0.16.0 -->

<!-- release-section: highlights:start -->

## Highlights

`cs optimize-container` is now a regular CLI command. It can compare services deployed together, test batch jobs and estimate storage across hosts.

- **Scan results.** Standard scans count each explicitly reviewed file once. [Scan comparisons](https://github.com/openai/codex-security/blob/npm-v0.16.0/sdk/typescript/docs/cli.md#matching-saved-scans) mark a finding `resolved` only when every prior occurrence has a documented fix at the scanned commit and the review covered every affected location.
- **Credential alerts.** Standard, Deep and diff scans can [skip standalone alerts for known-format API keys and tokens](https://github.com/openai/codex-security/blob/npm-v0.16.0/sdk/typescript/docs/cli.md#checked-in-credentials) via `SECURITY.md`. Passwords and runtime leaks remain in scope. Diff scans use the base commit’s policy.
- **Cloud publishing.** Preview and publish a [saved scanner import](https://github.com/openai/codex-security/blob/npm-v0.16.0/sdk/typescript/docs/cli.md#import-vendor-findings-locally) with `--import-id` without the original export. Cloud now accepts verified CrowdStrike Falcon Cloud Security 4.x IaC and Tenable One Code Repository findings.

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

**Container jobs.** Remove `--experimental` from `--plan`, `--demo` and `--skill` invocations. The old syntax exits with status 2.

```sh
# Before (0.15.1)
cs optimize-container --experimental --plan plan.json

# After (0.16.0)
cs optimize-container --plan plan.json
```

- **Probes.** Both app and dev images must pass the workload. Return boolean `true` for each check, list string results under `observations` and add `stateRead` and `stateWrite` for stateful plans.
- **Selection.** By default, the app must shrink without increasing either combined app/dev storage or the bytes needed to install and update the app once. Shared layers count once. Unknown costs block selection. If no pair qualifies (exit 1), check `savings.blockers` on compatible pairs. See the [plan guide](https://github.com/openai/codex-security/blob/npm-v0.16.0/sdk/typescript/docs/cli.md#optimize-a-container-image).

**OpenAI defaults.** Local `patch`, `verify-fix` and `validate` prefer Daybreak Blue when available. Use `--codex daybreak=false` for Standard access. [Multi-pass CLI patches](https://github.com/openai/codex-security/blob/npm-v0.16.0/sdk/typescript/docs/cli.md#choose-a-patch-model) default to `gpt-6-sol`. Use `--model` for all roles or set `--solver-model`, `--reviewer-model` and `--judge-model` separately. Changing models starts a new checkpoint.

**CI scripts.** For patching, fix verification, publishing and validation provider submissions, `--scan latest` stays in the current worktree. Pass a scan ID to select another checkout. Use `--dry-run=false` instead of `--dry-run false`. The same rule applies to `--mock`, `--create-pr` and `--external-sandbox`.

<details>
<summary>Other checks for scan runners</summary>

- **Deep Scan.** Temporary profiles can contain credentials. After a crash, wait for all scans sharing `CODEX_HOME` to stop before [removing leftover profiles](https://github.com/openai/codex-security/blob/npm-v0.16.0/sdk/typescript/docs/cli.md#configure-deep-scans).
- **Bulk scans.** If a saved request can’t be verified, restore its registration and receipt. [`--recover`](https://github.com/openai/codex-security/blob/npm-v0.16.0/sdk/typescript/docs/cli.md#recovering-failed-or-interrupted-bulk-scans) can start a new, billable attempt.
- **Pre-commit hooks.** [Reinstall generated hooks](https://github.com/openai/codex-security/blob/npm-v0.16.0/sdk/typescript/docs/cli.md#local-pre-commit-checks) to check staged files marked `assume-unchanged` or `skip-worktree`.

</details>

<!-- release-section: upgrades:end -->
