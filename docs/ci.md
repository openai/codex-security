# How this repository tests pull requests

This guide covers CI for contributions to Codex Security. For scans in your own
pipeline, see the [GitHub Action guide](../github-action/README.md). The
[`node-ci`](../.github/workflows/node-ci.yml) workflow selects jobs from the full
pull request diff. Every source run requires static checks. The final `ci`
gate also reports on PR edits. The
[selection rules](../.github/scripts/select-ci-checks.mjs) determine which other
jobs and version matrices run.

## Which checks run

| Changes in the pull request                                                                                                       | Checks selected                                                                                                                                                                                                                             | Exceptions                                                                                                                                                                                      |
| --------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Repository README, contributing guide, `docs/**/*.md`, Action or Docker README, or release guide                                  | Static checks, including Markdown formatting and the release guide’s recovery example.                                                                                                                                                      | The Action README also selects Action CI to verify generated inputs and examples.                                                                                                               |
| Markdown listed in the [SDK package manifest](../sdk/typescript/package.json), optionally with ordinary docs or the release guide | Build, inspect and install the archive on Ubuntu with Node 24.                                                                                                                                                                              | Removing or renaming a required guide still runs archive inspection.                                                                                                                            |
| TypeScript sources or tests in the SDK or MCP app, optionally with ordinary or packaged docs                                      | Full SDK suite on Linux, macOS and Windows. MCP, standalone plugin, deterministic eval and container checks also run. Installation covers the minimum supported Node majors and current Node 24 on Linux, plus macOS and Windows.           | Native plugin tests run on Linux, macOS and Windows. The shared SDK Git remote parser also selects Action CI.                                                                                   |
| Only `.ts` and `.mts` files under `sdk/typescript/tests-ts/`, including helpers                                                   | All SDK shards, packaging and an Ubuntu Node 24 installation with the Action adapter.                                                                                                                                                       | Skips containers and plugin suites. The Codex dependency pin test additionally selects deterministic evals.                                                                                     |
| Action metadata, wrapper sources, tests, npm manifests, locks or checked-in bundles                                               | Action CI checks a clean rebuild, runs the published CLI integration, and audits wrapper and runtime dependencies. It tests the PR-built package on Ubuntu Node 24 and runs focused SDK Action release tests when the SDK suite is skipped. | Fork PRs run validation and both audits. Same-repository PRs also run a hosted dry run.                                                                                                         |
| Standard time-budget eval modules, configuration or README, or triage eval scripts, assertions, README, manifest or lock          | Build the SDK and host plugin, verify the shared Codex version and run the [deterministic evaluation suites](../evals/README.md).                                                                                                           | Mixing these paths with product code selects full qualification.                                                                                                                                |
| Only edits to existing `mcp-app/tests/test_*_native.ts` modules in the plugin                                                     | Native plugin tests on all three platforms, workflow checks, MCP, plugin host, packaging and Unix installation checks.                                                                                                                      | Adding, deleting or renaming modules, or changing helpers, selects full qualification.                                                                                                          |
| Other paths or changes outside these combinations                                                                                 | Full qualification adds workflow checks, containers, current Node 26 and Windows Node 24.                                                                                                                                                   | Includes plugin skills, references, examples, schemas, build tooling and dependency configuration. Mixing the release guide or Action implementation with product source also takes this route. |

SDK shards wait for static checks and a successful package build on opening, reopening or updating a PR. Pushes to `main`, nightly and manual runs, and PR edits requiring full qualification still run the shards after a static-check failure if the package build succeeded. Tests are discovered from the source tree, so a new test runs even before it has recorded timing data.

The two Linux MCP jobs split the same test files as local MCP testing. Each starts the longest files first on its two Node workers. Refresh the slow-file estimates in [the MCP shard runner](../sdk/typescript/scripts/run-mcp-test-shard.mts) when shard durations drift apart.

## Advisory SDK reports

When the SDK test shards pass on a pull request, the **SDK review reports
(advisory)** job compares GitHub's test merge with its first parent, the
target branch revision used for the run. Open the Actions run summary for
the results or download the `sdk-review-reports` artifact for details.
GitHub retains the artifact for 14 days. This job is independent of the
required `ci` check.

- **Changed-line coverage.** `diff-cover` combines the six Linux shard
  reports for `sdk/typescript/src/`. `coverage.txt` lists uncovered lines.
  Only changed lines present in the coverage data count toward the percentage.
  A missing shard or a diff with no measured lines produces no score.
- **Public API changes.** API Extractor compares declarations for the package
  root (`.`) and `./server`, including types referenced by public signatures.
  Review `index.diff` and `server.diff` alongside the reports in `base/` and
  `current/`. An empty diff means the signatures are unchanged. Reviewers
  decide whether a change affects compatibility.

PRs that skip the SDK shards also skip both reports. The
[workflow](../.github/workflows/node-ci.yml) installs the
[report tools](../sdk/reports/) separately from the SDK. No coverage threshold
or checked-in API snapshot is required.

## Reusing checks after a PR edit

Every push to `main`, nightly run, manual `node-ci` dispatch, and pull-request
retarget runs the complete version matrices. Release automation still requires
successful CI for the exact main commit before publication. Editing a title or
body leaves source CI running. CI checks that the source result matches the pull
request, base, head, and test merge, waits if that check is still running, and
reports the verified source result, including static-check results, through the
required `ci` gate. If the source is still pending when the 40-minute classifier
times out, the edit fails without starting another suite. Wait for the source
to finish before retrying the edit.

For fork PRs, GitHub can record a request for approval as attempt 1 and start
the first jobs on attempt 2. CI verifies that the earlier attempt ended in
`action_required` with zero jobs for each such run. If GitHub omits the PR
association, CI also matches both repository IDs and the source branch to the
live PR. The run title and every referenced workflow must still identify the
same PR, target and test merge.

In a GitHub stack, the run title names the stack's destination branch. Each PR
above the bottom one targets the preceding branch, but GitHub builds its test
merge on the preceding PR's merge preview. CI verifies that preview and its
branch tip before reusing checks and again at the final gate. Changing the
target branch always runs the full suite.

If the PR event reports an older base, CI can verify the edit on a newer test
merge whose first parent is the current tip of that same branch. A stale merge
or a retarget with different parents needs a fresh PR event after the merge ref
updates. Reopening the PR or pushing a commit starts one. Rerunning an old
event keeps the old merge.

Only the original source run and an uninterrupted sequence of successful edits
can carry a green result. When both stacked branches change together, GitHub
can queue two source runs for the same preview. If the second is queued before
the first finishes cancelling, CI verifies the replacement as the source.
A failed source run stays red if all subsequent edits
failed or were cancelled for that same target. A cancelled source run, a retry,
a changed target, missing evidence or conflicting results require full
qualification. Use **Re-run all jobs** to retry an edit. A partial retry cannot
refresh a previous attempt's required checks.

## Required gate

The `ci` job checks every selected required job. A failed, cancelled, missing,
or unexpectedly skipped selected job fails the gate. An explicitly unselected
job can be skipped. Static checks are always required. The separate `test-quality`
workflow runs weekly property and mutation tests. Dispatch it to compare full SDK
shard layouts.

The required GitHub Actions checks on `main` are `ci` and `Validate PR Title`;
the title check also runs on pull request edits. If `ci` fails, open the selected
job named in the gate output.

## Diagnostics and local checks

The workflow-selection and gate tests run without installing dependencies:

```bash
node --test .github/scripts/test-ci-selection.mjs .github/scripts/test-verify-pr-source.mjs .github/scripts/test-release-guide.mjs
```

The [SDK testing guide](../sdk/typescript/TESTING.md) describes local behavioral
tests. For CI edits, also run actionlint and the repository's configured zizmor
checks. Test-runner changes should compare the same test inventory, outcomes,
and covered lines with the same Bun version, seed, and coverage settings before
promotion. A different runtime or disabled coverage is a different experiment.

Linux coverage artifacts are review evidence, not a percentage-based merge
gate. Mutation diagnostics also measure results without enforcing a minimum
score. Ordinary report upload failures do not replace the test result.

Only the same pull request can reuse caches saved on `refs/pull/<number>/merge`.
On a push to `main`, cleanup deletes only the caches of a PR merged at that commit.

Measure time until required checks pass separately from summed job execution
time, prerequisite waits, runner scheduling, approval waits, and manual retry
delays. Compare matching revisions and test configurations, including failed
runs.
