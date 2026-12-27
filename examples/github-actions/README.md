# GitHub Actions with Amazon Bedrock

The [workflow](codex-security.yml) runs the CLI with Amazon Bedrock, assumes an
AWS role through GitHub OIDC, and scans PR changes or a full repository. It
uploads findings from completed scans to GitHub Code Scanning. Use the
[Codex Security GitHub Action](../../github-action/README.md#scan-with-amazon-bedrock)
if you prefer a scan step with managed CLI installation and sandbox setup.

## Setup

1. Configure [GitHub OIDC in AWS](https://github.com/aws-actions/configure-aws-credentials#oidc-configuration-details)
   and create a role that can invoke your approved Bedrock model or inference
   profile, including streaming invocation when required. Restrict its trust
   policy to your repository and the `sts.amazonaws.com` audience. Without a
   GitHub environment, the subjects are:
   - PRs: `repo:OWNER/REPOSITORY:pull_request`.
   - Manual and scheduled runs on `main`: `repo:OWNER/REPOSITORY:ref:refs/heads/main`.
     Replace `main` with your default branch; allow other branches only if you
     intend to run manual scans there.
2. Add these repository variables under **Settings → Secrets and variables →
   Actions → Variables**:

   | Variable           | Value                                          |
   | ------------------ | ---------------------------------------------- |
   | `AWS_ROLE_ARN`     | ARN of the role created above                  |
   | `AWS_REGION`       | Region where the role can invoke the model     |
   | `BEDROCK_MODEL_ID` | Approved model or inference-profile identifier |

   Bedrock model access must already be enabled. No long-lived AWS access key or
   OpenAI API key is needed.

3. Confirm [GitHub Code Scanning and SARIF upload](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)
   are available. Private repositories need the appropriate GitHub Code Security
   entitlement. For downloadable reports only, remove the SARIF upload step and
   the `security-events: write` and `actions: read` permissions.
4. Check that the Ubuntu runner can start Bubblewrap. If its AppArmor policy
   restricts user namespaces, follow the [sandbox setup](../../docs/bedrock.md#check-the-sandbox-on-an-ubuntu-ci-runner)
   before checkout and AWS authentication.
5. Copy `codex-security.yml` into the target repository's `.github/workflows/`
   directory, review it, and merge it into the default branch.
6. In **Actions → Codex Security (Amazon Bedrock) → Run workflow**, run a baseline
   on the default branch, then open a same-repository test PR. Check coverage,
   alert locations, deduplication, and fixed-alert behavior in the destination
   repository before relying on the integration.

## Configuration

PR scans compare GitHub's default PR merge checkout against the event's immutable
base SHA. The credentialed `scan` job skips draft, fork, and Dependabot-triggered
PRs. Newer runs cancel older ones. Uncomment the schedule to enable weekly full scans.
Scans consume Bedrock inference usage.

The workflow uses standard mode with high reasoning effort. See
[scan options](../../sdk/typescript/docs/cli.md#scan-options-and-output) and
[Bedrock configuration](../../docs/bedrock.md#select-aws-credentials-and-a-model) for details.

The workflow sets up Python only for older CLI releases that include the
Python database helper.

To upgrade, change `CODEX_SECURITY_VERSION` to a reviewed CLI release and keep
the action dependencies pinned to full commit SHAs. Repeat the sandbox check,
manual baseline, and test PR on the workflow’s runner. Verify that the diff
uses the PR base and that the resulting SARIF appears under the expected
category. For scans longer than an hour, adjust the job timeout, requested AWS
session duration, and IAM role session limit together.

## Results

Findings are report-only by default. Set `FAIL_ON_SEVERITY: "high"` to fail the
scan job on high or critical findings.

To block merges until the scan job succeeds, require
**Codex Security scan completion** in your repository rules. Requiring `scan`
alone allows skipped jobs to satisfy the rule. The completion check has no
token permissions. It requires a successful job and exit code `0` from the
scan step, even when findings are report-only. Manual and scheduled runs use
**Codex Security full scan completion** so a full scan cannot satisfy the PR
check.

Enable **Require branches to be up to date before merging**. If a PR changes
target branches, confirm a new PR scan against the intended base before
merging. A previous success only covers the comparison in that run.

Draft, fork, and Dependabot-triggered PRs therefore get a failing completion
check. Marking a draft ready for review triggers a new run. Before requiring
the check, decide how to handle PRs that cannot run the credentialed scan.

| CLI exit code | Workflow result                                                           |
| ------------- | ------------------------------------------------------------------------- |
| `0`           | Completed scan; export and upload SARIF                                   |
| `1`           | Severity-policy violation; upload SARIF and keep the job failed           |
| Other nonzero | Execution failed or was interrupted; fail the job without uploading SARIF |

For exit `2`, inspect the logs and result JSON for the execution error. Scope
exclusions and deferred investigations do not fail the scan or bypass the
findings policy. Full and diff scans use separate SARIF categories so a diff
does not replace the full-repository baseline.

The workflow uploads only available files: `codex-security-result.json`,
`codex-security.sarif`, `report.md`, `scan-manifest.json`, and `findings.json`.
It retains them as seven-day artifacts, including after scan or upload failures.
Canceled jobs may not save them. Reports can contain source snippets and
vulnerability details; review repository access and retention.

## Trust boundary

Use this example only for trusted contributors on GitHub-hosted Linux runners.
A same-repository PR can change workflow code and receives model-invocation
credentials. Anyone who can push a branch can therefore affect this privileged
job, even if forks are skipped. For a wider contributor set, require reviewers through a protected
GitHub environment and [update the OIDC subject](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws).

Do not use `pull_request_target` to scan untrusted PR code with credentials, or
add PR-controlled dependency installs, builds, or commands to this job. The CLI
is installed outside the checkout before checkout; AWS credentials are scoped
to the scan step, and no `GH_TOKEN` or `GITHUB_TOKEN` is passed to the scanner.
Keep any additional scanner configuration maintainer-controlled. Only scan code
you are authorized to submit to the configured inference provider.

## OpenAI inference on a sample application

For an OpenAI API-key example with a protected environment, follow the
[Invoice Desk CI guide](../invoice-desk/README.md#ci-and-openai-scans).
