<!-- release-version: 0.14.1 -->

<!-- release-section: highlights:start -->

## Highlights

- **Dependency alerts.** Run [`cs dependency alerts . > alerts.sarif`](https://github.com/openai/codex-security/blob/npm-v0.14.1/sdk/typescript/docs/cli.md#export-dependency-alerts) to compare installed packages and lockfiles with OSV advisories. The CLI downloads advisory data and matches versions locally without calling a model. Each match points to the files that identify the affected version. Review the code to determine whether the vulnerability is reachable.
- **Hosted repository and path scans** now accept reports from checkouts that had local changes before the scan started. In 0.14.0, a lockfile generated during setup could cause the CLI to reject the report after the scan finished. The [scan manifest](https://github.com/openai/codex-security/blob/npm-v0.14.1/sdk/typescript/docs/hosted-scans.md#wire-contract) records the revision and a snapshot digest for a `git_worktree` target.

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

No changes to CLI arguments or SDK calls are required. If you need the exact committed files, start with a clean checkout. Hosted scans still reject changes detected during execution. Committed diff scans still require a clean checkout.

<!-- release-section: upgrades:end -->
