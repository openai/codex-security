<!-- release-version: 0.14.0 -->

<!-- release-section: highlights:start -->

## Highlights

Use [`cs validate`](https://github.com/openai/codex-security/blob/npm-v0.14.0/sdk/typescript/docs/validation.md#quickstart) to check a finding, a CVE, or a package against your code. For example, run `cs validate findings.json` to get a verdict for each finding, or `cs validate --package npm:lodash` to investigate advisories for a dependency.

- **Compare saved scans without a model call.** [`cs scans compare --skip-model`](https://github.com/openai/codex-security/blob/npm-v0.14.0/sdk/typescript/docs/cli.md#matching-saved-scans) uses finding IDs and saved matches. If an ID changed and there’s no saved match, the same issue can appear as both new and no longer observed.
- **Resume interrupted scans.** After a temporary DNS or socket failure, eligible Standard scans keep their saved session and show the resume command. During a Deep Scan, the Codex plugin now shows the scan ID as soon as the host provides it.
- **Keep hosted drafts with their parent.** A subagent that calls the draft tool first can no longer claim the parent’s unassigned scan when the host forwards the parent thread ID. A subagent can still write to a scan explicitly assigned to it.

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

- **Local validation output.** In a Git checkout with a commit, `cs validate findings.json` now prints a summary by default. If you saved the full text from stdout, use `--format md`. For automation, use `--format json` and read [`vulnerabilities[]`](https://github.com/openai/codex-security/blob/npm-v0.14.0/sdk/typescript/docs/validation.md#automate-checks). Prefix literal input with `text:` if it looks like a CVE ID or file path.
- **Dependency commands.** Replace `cs exploitability check` with `cs validate` and `cs exploitability run` with [`cs validate session`](https://github.com/openai/codex-security/blob/npm-v0.14.0/sdk/typescript/docs/dependency-exploitability.md#connect-your-agent). The old commands still work with a deprecation warning. Session commands still require `CODEX_SECURITY_ENABLE_DEPENDENCY_EXPLOITABILITY=1`.
- **SARIF imports.** A rules-only run with no `results` field now fails the entire import. Check that the scanner finished successfully and emit `"results": []` for a run with no findings. Reports with `"runs": []` and the [supported empty `endorctl` export](https://github.com/openai/codex-security/blob/npm-v0.14.0/sdk/typescript/docs/cli.md#results-and-exit-codes) remain valid.
- **Hosted Standard scans.** [Forward the executor’s thread ID](https://github.com/openai/codex-security/blob/npm-v0.14.0/sdk/typescript/docs/hosted-scans.md#wire-contract) in `_meta["openai/threadId"]` and preserve `_meta["x-codex-turn-metadata"].parent_thread_id` on subagent calls. Have the parent save the final draft for its scan.

<!-- release-section: upgrades:end -->
