<!-- release-version: 0.17.0 -->

<!-- release-section: highlights:start -->

## Highlights

`cs patch --mode multi-pass` now applies the best reviewed patch even if every candidate scores below 7/10. The CLI shows the score and the judge’s full feedback in the terminal and in draft pull or merge requests. The [multi-pass skill](https://github.com/openai/codex-security/blob/npm-v0.17.0/docs/multi-pass.md#propose-a-patch-in-the-plugin) returns the reviewed diff and leaves your checkout unchanged.

- **Saved findings.** Run `cs findings show OCCURRENCE_ID` in a terminal to preview the validation method, outcome, evidence and limitations. Check the scan report for the full details.
- **Dependency investigations.** Validation instructions now tell agents to follow multiline imports and distinguish runtime aliases from type-only imports. Resuming an investigation preserves pending service lookups and the project each file belongs to.
- **Finding evidence.** Standard and Deep scans now ask reviewers to trace distinct inputs to the same operation, verify each claimed effect and flag unresolved parser behavior in the report. A grouped finding should explain how each input reaches the reported effect.
- **Scan scope and recovery.** New local scans recognize exclusions when the same file has a different spelling on disk. Deep Scan respects Git ignore rules in selected directories and preserves worker errors during recovery. Stopped scans retain findings with non-Latin identifiers.
- **Progress and cost.** Worker events count once as saved logs catch up. Component costs use recorded usage, and token totals too large to report accurately are omitted.

<details>
<summary>How version checks changed for NuGet, RubyGems and Packagist</summary>

`cs validate` now uses each ecosystem’s version rules to check OSV advisory ranges and lists of affected releases.

**Before and after.** In this example, the OSV advisory saved in `run.sqlite` covers every release of `NuGet:Example.Codec` before `6.0.0`. The command is unchanged.

```sh
echo '{"package":"NuGet:Example.Codec","version":"6.0.0-rc.1"}' |
  cs validate session is-version-affected --state run.sqlite --json-stdin
```

| Version checked | `affected` in 0.16.0  | `affected` in 0.17.0 |
| --------------- | --------------------- | -------------------- |
| `6.0.0-rc.1`    | `null` (inconclusive) | `true`               |
| `6.0.0`         | `null` (inconclusive) | `false`              |

To assess exposure, verify which build ran and whether your application can reach the vulnerable code.

</details>

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

**Breaking change for multi-pass automation.** In 0.16.0, the CLI withheld patches below 7/10. In 0.17.0, `accepted` can include a lower score. If your workflow depends on the old threshold, run [multi-pass patching](https://github.com/openai/codex-security/blob/npm-v0.17.0/sdk/typescript/docs/cli.md#choose-a-patch-mode) in a clean, disposable checkout with `--json` and omit `--create-pr`. Check each accepted patch’s `score` and `feedback` before keeping or publishing the edits. To review a diff before applying it, use the plugin skill or the [resumable workflow](https://github.com/openai/codex-security/blob/npm-v0.17.0/sdk/typescript/docs/hosted-remediation.md#resumable-patches).

- **Validation in CI.** Package reports distinguish a `blocked` investigation from `pending` checks that never started. Treat both as unresolved. The blocked advisory shows the reason and, when available, the affected scope and evidence.
- **Automated patches.** `cs patch --create-pr` stops before pushing if GitHub or GitLab returns incomplete review data or a full page of 100 results without a match for the source project and commit. Inspect the branch’s open pull or merge requests before publishing the saved commit manually.
- **GitHub Enterprise Server.** If you use `GH_ENTERPRISE_TOKEN` or `GITHUB_ENTERPRISE_TOKEN` for [draft patch reviews](https://github.com/openai/codex-security/blob/npm-v0.17.0/sdk/typescript/docs/cli.md#create-or-resume-a-draft-pull-request), set `GH_HOST` to the push host and HTTPS port or use a host-qualified `GH_REPO`.

<!-- release-section: upgrades:end -->
