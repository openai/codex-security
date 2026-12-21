# Codex Security GitHub Action

Scan a repository or pull request with Codex Security in GitHub Actions. You can
set a severity threshold and export findings as JSON and, when available, SARIF.

[Quick start](#quick-start) · [Pull requests](#scan-pull-requests) · [Inputs](#inputs) · [Outputs](#outputs) · [Troubleshooting](#troubleshooting)

## Quick start

Start with a GitHub-hosted Ubuntu 24.04 x64 runner on GitHub.com or GitHub
Enterprise Cloud (`*.ghe.com`). OpenAI is the default provider, and the example
needs an API key with access to the selected model. See
[Inference providers](#inference-providers) for Bedrock, OpenRouter, and Fireworks.

Add your API key as a repository secret named `CODEX_SECURITY_API_KEY`, then
save this workflow in `.github/workflows/codex-security.yml`.
Review an `action-vX.Y.Z` release on the [GitHub releases page](https://github.com/openai/codex-security/releases).
Replace `REPLACE_WITH_REVIEWED_COMMIT` with the **full distribution commit SHA**
listed in its notes. That commit contains the Action bundles and CLI dependency lock.
When updating the pin, review the new release and run the workflow manually
before relying on scheduled scans. For a fork, use its owner and release.

The [repository workflow](examples/repository.yml) uses `gpt-5.6-sol` with a $5
estimated cost limit. Set `max-cost` to change that limit, or remove it to scan
without one. Requests already in progress can exceed the limit. For optional
Daybreak access, see [Daybreak access and refusals](#daybreak-access-and-refusals).

<!-- action-workflow:repository:start -->

```yaml
name: Codex Security repository
on:
  workflow_dispatch:
  schedule:
    - cron: "23 7 * * 1" # Mondays at 07:23 UTC

permissions:
  contents: read

jobs:
  security:
    runs-on: ubuntu-24.04
    timeout-minutes: 120
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Scan the repository
        id: security
        # Choose the distribution SHA as described at https://github.com/openai/codex-security/tree/main/github-action#quick-start
        uses: openai/codex-security@REPLACE_WITH_REVIEWED_COMMIT
        with:
          scope: repository
          model: gpt-5.6-sol
          effort: high
          max-cost: "5"
          fail-on-severity: none
        env:
          OPENAI_API_KEY: ${{ secrets.CODEX_SECURITY_API_KEY }}
```

<!-- action-workflow:repository:end -->

The workflow runs weekly on Mondays at 07:23 UTC. To run it manually, use
**Actions → Codex Security repository → Run workflow**.
Findings are report-only by default. Set `fail-on-severity` to fail on reported
findings at or above a selected severity. Scanner and required reporting errors
also fail the job. Intentional exclusions and investigation notes do not.

### Ubuntu sandbox setup

The Action checks that Codex can start its sandbox before using the scan
credential. If sandbox startup fails on a GitHub-hosted Ubuntu 24.04 VM and Codex
can load its configuration, the Action installs `bubblewrap` and
`apparmor-profiles`, loads the supplied
`bwrap-userns-restrict` AppArmor profile, and checks startup again.

Self-hosted runners and job containers must provide a working Codex sandbox.
The Action checks sandbox startup in both, but does not install system packages
or change AppArmor there. See the [sandbox documentation](https://learn.chatgpt.com/docs/sandboxing).

## Supported GitHub hosts and checkout URLs

The Action supports GitHub.com and GitHub Enterprise Cloud on `*.ghe.com`.
Checkout origins can use `https://` (port 443), SCP-style SSH
(`USER@HOST:OWNER/REPO.git`), or `ssh://` (port 22). Use a lowercase scheme
and a literal `OWNER/REPO` path without a query or fragment. Host and repository
names are case-insensitive. A `.git` suffix and trailing slash are optional.
When `origin` has several active fetch URLs, each must identify the triggering repository.
The Action reads the `repository` input as a literal checkout path, including spaces.

On GitHub.com, `ssh://git@ssh.github.com:443/OWNER/REPO.git` is also supported.
GitHub does not offer this SSH-over-443 endpoint for enterprises on `ghe.com`;
see [GitHub's SSH-over-HTTPS guidance](https://docs.github.com/en/authentication/troubleshooting-ssh/using-ssh-over-the-https-port).

### GitHub Enterprise Cloud

The workflows in this guide also support GitHub Enterprise Cloud with data
residency at `https://SUBDOMAIN.ghe.com`. The Action reads `GITHUB_SERVER_URL`
from the runner and requires the checkout origin to match that host and
`GITHUB_REPOSITORY`. No additional Action input or GitHub token is needed.
Use a reviewed Action commit containing this support.

Keep `persist-credentials: false` and use the triggering repository and revision.
HTTPS origins work with the checkout step above. For SSH origins, GitHub uses
the enterprise subdomain as the username, such as
`example-enterprise@example-enterprise.ghe.com:example/repo.git`.
See [GitHub's SSH guidance](https://docs.github.com/en/enterprise-cloud@latest/admin/data-residency/network-details-for-ghecom#using-ssh-with-ghecom).

Report artifacts use the runner's Actions artifact service. The separate
`github/codeql-action/upload-sarif` step uses the enterprise's code scanning
service and requires the permissions and availability described below.
Enterprise policies must permit the referenced actions. For Bedrock OIDC,
configure AWS trust for the enterprise issuer at
`https://token.actions.SUBDOMAIN.ghe.com`; see
[GitHub's feature differences](https://docs.github.com/en/enterprise-cloud@latest/admin/data-residency/feature-overview-for-github-enterprise-cloud-with-data-residency).

GitHub Enterprise Server remains unsupported. The Linux x64 runtime and
sandbox requirements apply on both supported GitHub Cloud hosts.

## Inference providers

`provider` and `model` map to `codex-security scan --provider` and `--model`.
The Action supports the four providers below and forwards credentials for the one
you select. The pinned CLI configures the provider and validates the model.

| `provider`         | Step environment                                       |
| ------------------ | ------------------------------------------------------ |
| `openai` (default) | `OPENAI_API_KEY`, or `CODEX_API_KEY` as a fallback     |
| `amazon-bedrock`   | AWS credentials and region; see the OIDC example below |
| `openrouter`       | `OPENROUTER_API_KEY`                                   |
| `fireworks`        | `FIREWORKS_API_KEY`                                    |

OpenAI scans in the Action require an API key in the step environment. The
standalone CLI can also use a saved ChatGPT login. The Action supplies
`gpt-5.6-sol` when you omit the OpenAI model. For other providers, pass a model
ID your credentials can access. For example, replace the quick-start scan step
with:

```yaml
- name: Scan with OpenRouter
  uses: openai/codex-security@REPLACE_WITH_REVIEWED_COMMIT
  with:
    provider: openrouter
    model: ${{ vars.INFERENCE_MODEL_ID }}
  env:
    OPENROUTER_API_KEY: ${{ secrets.OPENROUTER_API_KEY }}
```

Use `provider: fireworks` and `FIREWORKS_API_KEY` for Fireworks. Installation and
dry runs receive no provider credentials. For providers or settings outside the
Action's inputs, use the [direct CLI workflow](../examples/github-actions/README.md)
and check the options in your pinned CLI's `scan --help`.

## Scan with Amazon Bedrock

Set `provider: amazon-bedrock` and supply the exact Bedrock model ID your AWS
identity can invoke. No OpenAI API key or Codex login is needed.

This workflow uses GitHub OIDC to assume an AWS role and passes the temporary
credentials only to the scan step. Configure repository variables `AWS_REGION`,
`AWS_ROLE_ARN`, and `BEDROCK_MODEL_ID`. The role needs permission to invoke that
model, and its OIDC trust policy must restrict access to your repository and
approved branches or environments. See
[AWS credentials configuration](https://github.com/aws-actions/configure-aws-credentials#oidc-configuration-details)
for the role and identity-provider setup.

```yaml
name: Codex Security Bedrock
on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  security:
    runs-on: ubuntu-24.04
    timeout-minutes: 60
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Assume the Bedrock role
        id: aws
        uses: aws-actions/configure-aws-credentials@cbe3b392738ccf3f987d68400dafcf4b0624a56c # v6.2.4
        with:
          aws-region: ${{ vars.AWS_REGION }}
          role-to-assume: ${{ vars.AWS_ROLE_ARN }}
          role-duration-seconds: 3600
          output-env-credentials: false
          output-credentials: true
      - name: Scan with Bedrock
        id: security
        uses: openai/codex-security@REPLACE_WITH_REVIEWED_COMMIT
        with:
          provider: amazon-bedrock
          model: ${{ vars.BEDROCK_MODEL_ID }}
          effort: high
        env:
          AWS_REGION: ${{ vars.AWS_REGION }}
          AWS_ACCESS_KEY_ID: ${{ steps.aws.outputs.aws-access-key-id }}
          AWS_SECRET_ACCESS_KEY: ${{ steps.aws.outputs.aws-secret-access-key }}
          AWS_SESSION_TOKEN: ${{ steps.aws.outputs.aws-session-token }}
```

Follow the [quick start](#quick-start) to pin the Action. By default, the job
reports Bedrock findings in its summary. You can also configure a severity
threshold, annotations, artifacts, and SARIF uploads.

Both `mode: standard` and `mode: deep` use the selected AWS credentials. Allow
enough time in the AWS role session and job timeout for the scan to finish;
the Action does not renew exported temporary credentials. For PR scans, apply
the same trusted-contributor restrictions as [Scan pull requests](#scan-pull-requests).

You can also supply `AWS_BEARER_TOKEN_BEDROCK` and a region directly to the step.
The Action forwards AWS region, profile, web-identity, and container-credential
settings used by the CLI. It keeps its private home directories, so profiles
must specify absolute `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` paths
instead of relying on the runner's `~/.aws` files. Installation and dry runs
receive no provider credentials; Bedrock scans receive no OpenAI API key.
See [Bedrock setup](../docs/bedrock.md) for model access and authentication, or
the [CLI workflow](../examples/github-actions/README.md) to run without the Action.

## Daybreak access and refusals

Daybreak is optional. You can use the Action with a general-purpose model your
credentials can access under standard safeguards. Some security tasks may trigger
model refusals or API cybersecurity safety blocks. If a refusal or safety block
aborts the scan, the Action fails even with `fail-on-severity: none`, which
applies only to findings. Check the job summary and logs for the reason. A failed
scan does not mean the repository has no vulnerabilities.

For authorized security work that needs reduced refusals,
[request Daybreak access](https://openai.com/form/enterprise-trusted-access-for-cyber/).
After organization approval, enable the required program for the API project
and use a key from that project. Daybreak reduces some refusals but does not
remove every safeguard or guarantee that a scan will complete.

To select an approved Cyber access program with the OpenAI provider, add
`cyber-access-program: daybreak_blue` to the scan step's `with` settings.
The input also accepts `standard` and `daybreak_red`; choose a program supported
by your model and API project. Leaving it unset preserves CLI defaults.
Selecting `standard` does not require Daybreak approval. Selecting a Daybreak
program does not grant access; an unavailable program or incompatible model
causes the scan to fail.

The API-project instructions above apply to `provider: openai`. For Bedrock,
use an approved model ID and AWS provisioning as described in
[Bedrock setup](../docs/bedrock.md#daybreak-blue-and-red).

## Scan pull requests

Use the same API-key secret and Action commit as in the quick start. The
[pull-request workflow](examples/pull-request.yml) checks out the PR head with
full history and requires a completed scan of the event's snapshot or a verified
empty diff. For each protected target branch, require the matching
`Codex Security / <target-branch>` check from the GitHub Actions app in the
branch's merge policy. For example, require **Codex Security / main** on `main`.

You also need an independent merge-time gate that requires a fresh scan whenever
the live base changes, including after this check passes. GitHub can reuse a
successful head check after a base-only update, even with strict up-to-date
checks if the new base is already an ancestor of the head. This example does
not implement that gate, so its check alone cannot establish that the current
merge diff was scanned. The Action does not support `merge_group` events;
require this check only on branches without a merge queue.

If branch protection requires a check named **Codex Security**, let the
target-specific check run once, then replace the old requirement with
`Codex Security / <target-branch>`. Otherwise GitHub waits for the old check
before allowing a merge.

GitHub can evaluate checks on the shared head commit when a test merge commit
has no status, so the check name includes the target branch. Before scanning
and before accepting a result, the workflow uses read-only pull request and
Git-ref access on the triggering GitHub host to verify the event's head, target
branch, and live base SHA. The pull record's base SHA alone can lag the branch
tip. Verification fails if the snapshot changes during a run.

Each workflow run gets its own concurrency group through `github.run_id`.
Rerunning an older event uses its original snapshot and group. After retargeting,
use the workflow run for the current PR event. If the target has advanced since
that event, update the PR branch to trigger a fresh scan.
See GitHub's [required-check evaluation](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks)
and [rerun semantics](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs).

When the required check must establish which workflow ran, use an
[organization ruleset that requires a workflow](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#require-workflows-to-pass-before-merging)
from a protected ref. Selecting the GitHub Actions app identifies the app, not a
particular workflow or ref. Code owner approval for `.github/workflows/` and
`CODEOWNERS`, together with dismissing stale approvals, protects edits in the PR
being reviewed. It does not stop a workflow on another writable branch from
creating a check with the same name and app on that PR's head, so it cannot
substitute for the protected-ref workflow requirement.

<!-- action-workflow:pull-request:start -->

```yaml
# Configure branch protection and merge-time freshness before requiring this check.
# https://github.com/openai/codex-security/tree/main/github-action#scan-pull-requests
name: Codex Security PR
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review, edited]

permissions:
  contents: read
  pull-requests: read

concurrency:
  # Each push gets its own group. A rerun cannot cancel a newer scan, even
  # when the target branch changed only in case.
  group: codex-security-pr-${{ github.event.pull_request.number }}-${{ github.run_id }}
  cancel-in-progress: true

jobs:
  security:
    if: >-
      github.event.pull_request.head.repo.full_name == github.repository &&
      (github.event.action != 'edited' || github.event.changes.base != null)
    name: Scan changes
    runs-on: ubuntu-24.04
    timeout-minutes: 60
    outputs:
      scan-status: ${{ steps.security.outputs.scan-status }}
      skip-reason: ${{ steps.security.outputs.skip-reason }}
    steps:
      - &verify-current-pr
        name: Verify the PR still matches this scan
        env:
          GH_TOKEN: ${{ github.token }}
          PR_NUMBER: ${{ github.event.pull_request.number }}
          PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          PR_BASE_REF: ${{ github.event.pull_request.base.ref }}
          PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: |
          current=$(gh api --hostname "${GITHUB_SERVER_URL#https://}" "repos/$GITHUB_REPOSITORY/pulls/$PR_NUMBER" --jq '[.head.sha, .base.ref, .base.sha] | @tsv')
          expected=$(printf '%s\t%s\t%s' "$PR_HEAD_SHA" "$PR_BASE_REF" "$PR_BASE_SHA")
          if [ "$current" != "$expected" ]; then
            echo 'The PR head or target changed. Run the workflow for the current PR snapshot.' >&2
            exit 1
          fi
          base_ref=$(printf '%s' "$PR_BASE_REF" | jq -sRr @uri)
          live_base=$(gh api --hostname "${GITHUB_SERVER_URL#https://}" "repos/$GITHUB_REPOSITORY/git/ref/heads/$base_ref" --jq '.object.sha')
          if [ "$live_base" != "$PR_BASE_SHA" ]; then
            echo 'The PR head or target changed. Run the workflow for the current PR snapshot.' >&2
            exit 1
          fi
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
          persist-credentials: false
      - name: Scan PR changes
        id: security
        uses: openai/codex-security@REPLACE_WITH_REVIEWED_COMMIT
        with:
          scope: diff
          model: gpt-5.6-sol
          effort: high
          max-cost: "5"
          fail-on-severity: high
        env:
          OPENAI_API_KEY: ${{ secrets.CODEX_SECURITY_API_KEY }}

  required-review:
    name: ${{ github.event.action == 'edited' && github.event.changes.base == null && 'metadata / ' || '' }}Codex Security / ${{ github.event.pull_request.base.ref }}
    needs: security
    if: always() && (github.event.action != 'edited' || github.event.changes.base != null)
    runs-on: ubuntu-24.04
    steps:
      - *verify-current-pr
      - name: Require a completed review or an empty diff
        env:
          SCAN_JOB_RESULT: ${{ needs.security.result }}
          SCAN_STATUS: ${{ needs.security.outputs.scan-status }}
          SKIP_REASON: ${{ needs.security.outputs.skip-reason }}
        run: |
          test "$SCAN_JOB_RESULT" = success
          if [ "$SCAN_STATUS" = completed ]; then
            exit 0
          fi
          test "$SCAN_STATUS" = skipped
          test "$SKIP_REASON" = empty-diff
```

<!-- action-workflow:pull-request:end -->

The scan job fails on high or critical findings, scanner errors, or required
reporting errors. After a failure, a later step with `if: failure()` in the same
job can read any validated reports through the Action outputs. Set
`upload-artifacts: 'true'` to make those reports downloadable after the job ends.
File and line annotations are enabled by default.

Retargeting a PR triggers the example workflow through the `edited` event,
even if the head commit stays the same. Title and body edits use a separate
check name and skip scanning, preserving the required result for that target.

For `pull_request`, GitHub runs required ruleset workflows on `opened`,
`synchronize`, and `reopened`. After retargeting a PR covered by that rule, push
a new commit or close and reopen the PR to scan the new base.
See [GitHub's supported ruleset triggers](https://docs.github.com/en/enterprise-cloud@latest/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#supported-event-triggers).

For scan-triggering events, the separate `Codex Security / <target-branch>`
job runs even if the scan job is skipped. It passes only when the scan job
succeeds and reports a completed scan or a verified empty diff. A dry run,
cancellation, or skipped scan job fails the required check.

Use PR scanning for trusted contributors with branches in the calling repository.
To scan Dependabot PRs, also configure `CODEX_SECURITY_API_KEY` as a
[Dependabot secret](https://docs.github.com/en/code-security/reference/supply-chain-security/troubleshoot-dependabot/dependabot-on-actions#accessing-secrets).
The same workflow uses that secret for Dependabot runs and the Actions secret for
other runs. Missing credentials fail with setup guidance.

The scan job skips fork PRs, so the required check fails for those PRs. Repositories
accepting fork contributions need an approved review process for them before
using this check as a merge requirement. `pull_request_target` and `workflow_run`
are not supported.

The scanner uses applicable `SECURITY.md` guidance from the checked-out revision,
including policy changes in the PR. Review those changes alongside the code.

## Scan settings

The Action defaults to `mode: standard` for repository, selected-path, and diff scans.
Keep unrelated credentials and deployment steps in separate jobs.

- Set `paths` to newline-separated files or folders to scan part of a repository.
  Names such as `src/[slug]/page.tsx` are literal paths; glob characters are not expanded.
  This requires repository scope.
- For diff scans outside PR events, set `diff-base`. Use a full ref such as
  `refs/heads/release` or a commit ID if a branch and tag share a name.
  The Action checks that the scan identifies the requested base and head.
- Set `dry-run: 'true'` with `fail-on-severity: none` to check configuration and
  sandbox startup without an API key or model calls. Use a separate setup job;
  dry-run does not assess code or verify model access.

For a Deep scan of a repository or selected paths, add these inputs to the scan step:

```yaml
with:
  mode: deep
  max-time-hours: "1"
```

Deep mode does not support diff scans. `max-time-hours` limits Deep discovery (the Action converts hours to CLI minutes);
finalization can take additional time. It is unset by default, which uses the
CLI's default of 96 hours. Set an explicit budget for Deep scans that leaves
room for finalization within your job timeout. The one-hour discovery budget
above leaves time for setup and finalization within the repository workflow's
two-hour job timeout.

## Reports

The Action lists the highest-severity findings first in the job summary and
source annotations, preserving scan order within each severity level. Set
`upload-artifacts: 'true'` to upload full reports. When the job summary is
enabled, it links to the artifact.
Anyone signed in to GitHub with read access to the repository can download the
reports, which can contain source code and vulnerability details. Set
`retention-days` to change the default of seven days.

The job summary and log show how many review items the scan deferred, even
when it reported no findings. If the CLI omitted that information, the Action
shows `unavailable`. Deferred items do not change the severity policy.

The summary shows scope limitations before up to 10 diagnostics and 30
findings, highest severity first. If a finding does not fit, the summary omits
it and the remaining findings. The summary counts entries omitted because
of the display limits or the 58,000-byte budget. Check the reports for full
findings and the logs for full diagnostics, including setup errors.

The job summary includes the configured provider, reported input/cached/output
token usage, and estimated USD cost. Both the summary and the log show the
CLI's cost range or indicate when the upper estimate is unavailable.
The numeric `estimated-cost` output keeps the CLI's baseline estimate.
Missing measurements or pricing appear as `unavailable`; measured zeros remain
zero. Cost estimates are not billing totals.

The Action reports through the normal Actions job check. The summary and final
log message distinguish a severity-threshold failure from an incomplete scan or
required reporting error. With `fail-on-severity: none`, findings are report-only;
scanner and required reporting errors still fail the Action.

A completed scan means the configured analysis produced a valid result. Scope
exclusions, deferred investigations, and other coverage notes remain in the
review notes. They do not create a separate scan outcome or bypass the
findings policy. Completion does not certify that every vulnerability was found.

CLI outcomes map to Action results as follows:

| CLI exit                      | Action result                                                                  |
| ----------------------------- | ------------------------------------------------------------------------------ |
| `0`                           | `scan-status: completed`, `policy-status: passed`; the step succeeds.          |
| `1`                           | `scan-status: completed`, `policy-status: failed`; the step fails on findings. |
| `2` or an interrupted process | `scan-status: failed`, `policy-status: not-evaluated`; the step fails.         |

A verified empty diff succeeds with `scan-status: skipped` and
`skip-reason: empty-diff`, including when a severity threshold is configured.
A dry run checks local setup and requires `fail-on-severity: none`.
Use the [required PR check](#scan-pull-requests) to handle skipped scan jobs as
well as the Action's own results.

The Action checks that required JSON reports identify the same scan as the CLI
result. It verifies the saved manifest's target and status and checks that the
saved finding count matches the CLI result.

After an execution failure, the Action returns paths to usable reports and sets
`sarif-upload-ready: false`. Invalid or missing required reports, a changed
checkout, and requested artifact-upload or runtime-cleanup failures also fail
the step. Empty diffs and dry runs use `scan-status: skipped`.

SARIF is optional. Before enabling upload, the Action checks for UTF-8 JSON
with unique object keys, a SARIF 2.1.0 report with at least one run and a
driver name for each run, and supported source references. If the CLI cannot
produce the report or these checks fail, the Action warns and sets
`report-status: partial` and `sarif-upload-ready: false`. Summaries, annotations,
and JSON reports remain available, and the scan outcome is preserved. This report
availability status does not describe scan coverage. A requested
artifact upload that fails still fails the Action.

The Action also withholds SARIF if a run's scan ID differs from the scan
manifest. This check applies to both current and legacy CLI exports.

### GitHub code scanning

Grant the job `security-events: write` and, for private repositories,
`actions: read`, alongside `contents: read`. When extending the pull-request
workflow, retain `pull-requests: read` in the job's permissions map for its
snapshot checks; a job-level map replaces the workflow-level permissions.
Set `id: security` on the scan step, then add this step after it:

```yaml
- name: Upload security findings
  if: ${{ always() && steps.security.outputs.sarif-upload-ready == 'true' }}
  uses: github/codeql-action/upload-sarif@b96794f015dfd88f77b49b1c93e0fa7110f94c63 # v4.38.0
  with:
    sarif_file: ${{ steps.security.outputs.sarif-path }}
    sha: ${{ steps.security.outputs.scanned-sha }}
    ref: ${{ steps.security.outputs.analysis-ref }}
    category: codex-security-repository
```

Completed scans remain uploadable when findings exceed the severity threshold.
Failed or interrupted scans, empty diffs, and dry runs are not uploadable.
Use a distinct category for each scan scope, such as repository and PR scans.
The Action removes the CLI scan identifier from SARIF automation details so the
uploader can apply that category.
See [GitHub's SARIF upload requirements](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)
for code scanning availability and permissions.

### Publish SARIF from a separate job

For trusted default-branch pushes, copy the [split SARIF workflow](examples/split-sarif.yml)
into `.github/workflows`, pin a reviewed Action distribution commit as in
[Quick start](#quick-start), and configure `CODEX_SECURITY_API_KEY`.

The scan job checks out the triggering SHA with `contents: read` and receives the
inference key. It stages eligible SARIF as one unarchived file with one-day
retention. A severity threshold can fail the scan and the overall workflow while
still allowing publication. SARIF can contain source and vulnerability details,
so restrict artifact access.

Only the publisher has `security-events: write`. It runs on a fresh hosted
runner without a checkout or inference key. It checks the scan SHA and ref
against the push, downloads the immutable artifact by ID from the same run,
verifies its digest and requires exactly one regular file from the producing
attempt. You can retry the publisher until the artifact expires, then rerun the
full workflow. Without source, the uploader relies on the CLI for fingerprints
and source-line hashes. The publisher still parses scanner-controlled SARIF.
A compromised scanner can falsify findings and use its inference key and
artifact-service credentials.

For pull requests, use the [PR workflow's](examples/pull-request.yml)
same-repository and current head/base checks, define how to handle forks and
secrets, bind uploads to the verified PR head/ref, and preserve the required
review gate. Never execute untrusted PR code with scan or publishing credentials
under `pull_request_target`.

## Runtime

The Action installs a pinned CLI release from npm using a committed dependency
lock. It runs on Linux x64 with the GitHub Actions Node 24 runtime. Codex uses
the system Bubblewrap from `PATH`. See [Ubuntu sandbox setup](#ubuntu-sandbox-setup)
for VM setup and requirements for self-hosted runners and job containers.

Install npm and Node.js outside the checkout. The Action searches the runner’s
`PATH` and skips checkout directories and links back into them. Use
`actions/setup-node` to select an installation.

The development lock pins CLI 0.6.0. Releases with the legacy database helper
also need Python 3.11 or later outside the checkout. GitHub-hosted Ubuntu 24.04
includes Python. Use `actions/setup-python` to select another installation.
Python helpers preserve the selected virtual environment and library settings.
The release workflow updates the lock after verifying the published CLI.
Node-only releases skip interpreter discovery.

The scan coordinator and Deep Scan workers retain the runner's process tracking
marker. Pass the environment variables listed under [Inference providers](#inference-providers)
to the scan step. The Action removes temporary runtime files after the job.
Reports remain available to downstream steps.

The Action uses the CLI’s validated JSON result for findings and scan status.
If the CLI exits without a usable result, the Action reports failure and leaves
report paths empty; it does not recover unvalidated files from disk.

### Request attribution

The Action adds `codex_security_integration=github_action` and
`codex_security_provider` (the configured provider family) through the CLI's existing
`responses_api_metadata` setting. These accompany the CLI's request attribution
on model requests supported by the provider. This attribution contains no
repository, workflow, run, actor, credential, or finding data.
Native managed configuration may override the provider selection before inference.

The Action sets `analytics.enabled=false`. Request metadata is
separate from native analytics and does not create an additional telemetry
request or publish scan results to Codex Security Cloud. Requests sent to other
providers do not establish OpenAI-side usage reporting. Use the corresponding
inputs to control summaries, annotations, and artifact uploads.

## Troubleshooting

- **Checkout or history errors:** use the triggering revision, `fetch-depth: 0`
  for PRs, and `persist-credentials: false`.
- **CLI installation errors:** Even dry runs need HTTPS access to
  `registry.npmjs.org` by default. The installer ignores runner proxy variables.
  On trusted runners, set `use-runner-npm-config: 'true'` to use `NPM_CONFIG_USERCONFIG`,
  `NODE_EXTRA_CA_CERTS`, or both for installation. Both files must be outside the
  checkout. For a mirror, set the default `registry=` in the npmrc. A scoped
  registry alone can still send requests to public npm. Supply credentials in
  the file because the installer receives neither `NODE_AUTH_TOKEN` nor
  `NPM_TOKEN`. The scan receives neither file path.
- **Authentication errors:** for OpenAI, check the repository secret and model access.
  For Bedrock, check the AWS identity, session expiry, region, and permission to
  invoke the exact model ID. For OpenRouter or Fireworks, check the corresponding
  API key and model ID in [Inference providers](#inference-providers).
- **Sandbox startup errors:** for jobs running directly on GitHub-hosted Ubuntu
  24.04 VMs, inspect the package-install and AppArmor diagnostics. On self-hosted
  runners and in job containers, configure the sandbox before running the Action.
  Installing Bubblewrap alone does not load Ubuntu's required AppArmor profile.
- **Missing SARIF uploads:** inspect `scan-status`, `report-status`, and
  `sarif-upload-ready`.
- **Failed scans:** inspect the CLI diagnostics for execution errors. Scope
  exclusions and deferred investigations in the review notes do not cause
  execution failures or bypass the severity policy.

CLI diagnostics stream by default. Set `verbose: 'false'` for lifecycle and
elapsed-time messages only.

<a id="upgrading-from-action-020"></a>

## Update a pinned Action

Use the [quick start](#quick-start) to choose a new distribution SHA. Keep
`dry-run: 'true'` in a separate setup job with `fail-on-severity: none`.
Run a manual scan with the model, cost limit, and reporting options your
production workflow uses. Confirm that the summary and any expected artifacts
appear before using the new pin for a required check.

For GitHub-hosted Ubuntu VMs, check the sandbox instructions shipped with the
release you pin. Remove a manual Bubblewrap setup step once your pin includes
[automatic sandbox setup](#ubuntu-sandbox-setup). Self-hosted runners and job
containers supply their own sandbox.

## Development

From the repository root, use Node.js 24 to check the committed files and audit
both dependency locks.

```bash
npm --prefix github-action ci --ignore-scripts --no-audit --no-fund
npm --prefix github-action run validate
npm --prefix github-action audit --audit-level=high
npm --prefix github-action/runtime audit --omit=dev --audit-level=high
```

After editing `action.yml` inputs or outputs, or workflows in
`github-action/examples/`, run
`npm --prefix github-action run docs` to regenerate the README. After changing
bundled source or the runtime lock, run `npm --prefix github-action run build`.
Review the generated README and `dist/*.cjs` changes, rerun validation, and
commit them with their source changes.

On Linux x64 with a working sandbox, run the published CLI integration and
packaged smoke tests.

```bash
npm --prefix github-action/runtime ci --ignore-scripts --no-audit --no-fund
npm --prefix github-action run test:cli
node github-action/scripts/linux-smoke.mjs
```

Validation covers types, tests, Action metadata, documentation, and reproducible
bundles. CI tests the result adapter against the pinned CLI and SARIF exporter
with synthetic scans; a local inference fixture checks request attribution and
the analytics opt-out with synthetic credentials. Neither calls an external model.

The `@openai/codex-security` dependency in `runtime/package.json` determines the
installed CLI version. Main uses an already published CLI baseline so checks can
run while a release PR prepares the next version; that baseline may lag the
latest release. To upgrade it, update the dependency, regenerate
`runtime/package-lock.json`, rebuild the bundles, and run validation.

See [the release process](../RELEASING.md) for publication, verification, and
recovery. The [quick start](#quick-start) explains which commit consumers pin.

<!-- prettier-ignore-start -->

<!-- action-reference:start -->

## Inputs

Inputs are strings. Quote booleans and use newline-separated literal paths for lists.

| Input | Default | Meaning |
| --- | --- | --- |
| `repository` | `${{ github.workspace }}` | Checkout root. Use paths to select folders within the checkout. |
| `scope` | `repository` | repository scans the checkout or selected paths; diff scans changes from a base revision. |
| `paths` | Unset | Files or folders relative to the checkout, one literal path per line. Requires scope: repository; glob patterns are not expanded. |
| `diff-base` | Unset | Diff base revision. Defaults to the PR merge base; required outside PRs when scope is diff. |
| `mode` | `standard` | standard or deep. Deep supports repository scans, including selected paths; not diff scans. |
| `provider` | `openai` | Inference provider: openai, openrouter, fireworks, or amazon-bedrock. Pass its credentials to the scan step. |
| `model` | Unset | Model used for the scan. Defaults to gpt-5.6-sol for OpenAI; other providers require an explicit model ID. Cost limits require CLI pricing support for the model. |
| `cyber-access-program` | Unset | Cyber access program for the OpenAI provider: standard, daybreak_blue, or daybreak_red. Unset preserves CLI defaults. Daybreak requires organization approval and access enabled for the API project. Model access is checked separately. |
| `effort` | `xhigh` | Reasoning effort passed to Codex; supported values depend on the model and provider. |
| `max-cost` | Unset | Estimated cost limit in USD for the scan. Must be positive; in-flight requests can exceed it. Unset means no cost limit. |
| `max-time-hours` | Unset | Deep discovery budget in hours, greater than 0 and at most 96. Unset uses the CLI default. Finalization can take longer; the job timeout still applies. |
| `fail-on-severity` | `none` | none reports findings without failing the Action. Select low, medium, high, or critical to fail on findings at or above that severity. Scanner and required reporting errors also fail the Action. |
| `verbose` | `true` | Stream CLI diagnostics to the job log. Set false for lifecycle and elapsed-time messages only. |
| `dry-run` | `false` | Validate local configuration without a scan or API key. Does not verify authentication or model access. Requires fail-on-severity: none; use a separate non-required job. |
| `use-runner-npm-config` | `false` | Use runner-provided NPM_CONFIG_USERCONFIG and NODE_EXTRA_CA_CERTS only to install the pinned CLI. Supply absolute paths to readable regular files outside the checkout. |
| `summary` | `true` | Write a human-readable job summary. |
| `annotations` | `true` | Emit up to 50 finding annotations. Full findings remain in reports. |
| `upload-artifacts` | `false` | Upload only validated reports. If the summary input is enabled, the job summary links to the artifact. Reports may contain source code and vulnerability details. |
| `artifact-name` | `codex-security` | Report artifact name; choose distinct names for matrix jobs and multiple invocations. |
| `retention-days` | `7` | Artifact retention, 1–90 days (subject to repository limits). |

## Outputs

All outputs are strings. An empty cost or count means unavailable, not zero.

| Output | Meaning |
| --- | --- |
| `sarif-path` | Absolute validated SARIF file path, or empty when unavailable or withheld. |
| `json-path` | Absolute canonical findings JSON path, or empty when unavailable or withheld. |
| `manifest-path` | Absolute scan manifest path, including scan status and scope, or empty when unavailable or withheld. |
| `coverage-path` | Legacy coverage JSON path. Empty for current CLI results. |
| `results-directory` | Runner-local reports directory; do not upload it recursively. |
| `scan-status` | completed, failed, or skipped. Completed means analysis produced a valid result. Skipped is reserved for empty diffs or dry-run. |
| `skip-reason` | empty-diff or dry-run when no scan ran; otherwise empty. |
| `policy-status` | passed, failed, or not-evaluated. Failed or skipped scans are not-evaluated. |
| `report-status` | ready, partial, or failed. Missing optional SARIF yields partial without failing the scan; required reporting failures yield failed. |
| `exit-code` | CLI exit code, or empty if the CLI was not started. 0 means success, 1 means findings policy failed, and 2 means execution failed. |
| `cli-version` | Installed Codex Security CLI version, or empty if runtime setup was skipped or failed. |
| `scanned-sha` | Verified checkout commit SHA. |
| `analysis-ref` | GitHub ref matching the scanned revision. |
| `sarif-upload-ready` | true when a completed scan has validated SARIF tied to a publishable immutable revision. Remains true when the severity policy fails. |
| `critical-count` | Number of critical findings, or empty if unavailable. |
| `high-count` | Number of high findings, or empty if unavailable. |
| `medium-count` | Number of medium findings, or empty if unavailable. |
| `low-count` | Number of low findings, or empty if unavailable. |
| `informational-count` | Number of informational findings, or empty if unavailable. |
| `deferred-count` | Number of review items deferred by the scan, or empty if unavailable. |
| `estimated-cost` | Estimated USD cost reported by the CLI. Empty means unavailable, not zero. |

<!-- action-reference:end -->

<!-- prettier-ignore-end -->
