# Azure Pipelines with Amazon Bedrock

Use this [pipeline](azure-pipelines.yml) on Azure DevOps Services to scan a
separate Azure Repos Git repository with Amazon Bedrock. Keep the definition in
a trusted tooling repository. It installs the CLI, checks out the target, and
assumes an AWS role through OIDC on a Microsoft-hosted Linux agent. You can queue
a full scan or a diff between commits, retain reports, and optionally publish
SARIF to the target repository's Advanced Security view.

## Setup

1. Copy [`azure-pipelines.yml`](azure-pipelines.yml) into the tooling repository.
   Set `resources.repositories.target.name` to the approved `Project/Repository`
   and adjust the default `targetRef`. Fix the repository name in reviewed YAML;
   do not accept arbitrary scan targets at queue time.
2. Install the [AWS Toolkit for Azure DevOps](https://github.com/aws/aws-toolkit-azure-devops/releases)
   extension in your organization. Create an AWS service connection named
   `codex-security-bedrock` with **Use OIDC** and an AWS role ARN; leave access
   keys unset. Follow the [AWS OIDC setup guide](https://aws.amazon.com/blogs/modernizing-with-aws/how-to-federate-into-aws-from-azure-devops-using-openid-connect/).
   Restrict the role trust to the service connection's actual issuer, audience,
   and subject. Authorize only this pipeline to use the connection.
3. Set `awsRegion` and `bedrockModelId` to an available, approved Bedrock model or
   inference profile. Grant the role only the required Bedrock invocation
   permissions for those resources. The requested AWS session is one hour,
   matching the job timeout; configure the role to allow that duration.
4. Create a pipeline pointing at the copied YAML. Grant its project build
   service identity read access to the target repository and authorize the
   repository resource. Cross-project checkout needs explicit access in the
   target project; do not disable project-scoped job authorization to work around
   a missing grant. See [multi-repository checkout permissions](https://learn.microsoft.com/en-us/azure/devops/pipelines/repos/multi-repo-checkout?view=azure-devops).
5. Keep `publishToAdvancedSecurity: false` for artifact-only runs. To enable the
   native findings view, enable the required GitHub Code Security / Advanced
   Security entitlement on the **target** repository and grant the pipeline
   identity permission to publish its results. Then opt in when queuing a run.
   See [third-party SARIF publishing](https://learn.microsoft.com/en-us/azure/devops/repos/security/github-advanced-security-code-scanning-third-party?view=azure-devops).

The template pins the CLI and Node.js. It sets up Python only for older CLI
releases that include the Python database helper. Azure Pipelines resolves task
updates within the selected major versions. To update `codexSecurityVersion`,
choose a reviewed CLI release with native Bedrock authentication, committed-diff
scans, and SARIF export. On the selected hosted agent, check
[Bubblewrap startup](../../docs/bedrock.md#check-the-sandbox-on-an-ubuntu-ci-runner)
before checkout and AWS authentication. Then run a baseline and a diff against
a known commit. Verify both artifacts and the target commit for any published
SARIF before adopting the new version.

## Run a scan

Choose **Run pipeline** from the trusted tooling branch, then set:

| Parameter                   | Meaning                                                                                                                |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `targetRef`                 | Target branch or tag, defaulting to `refs/heads/main`.                                                                 |
| `scanMode`                  | `full` for a baseline, or `diff` for changes relative to a base revision.                                              |
| `baseRevision`              | Used only for `diff`; defaults to `HEAD^` (the preceding commit). Prefer an exact base commit SHA for reproducibility. |
| `failOnSeverity`            | `none` is report-only; select a severity to fail on findings at or above it.                                           |
| `publishToAdvancedSecurity` | Opt in to native SARIF publishing after completing its setup.                                                          |

Start with a full scan. For a later committed-diff scan, select the target branch
and a base revision present in that repository's history. The checkout fetches
full history; Codex Security resolves the diff against the checked-out commit.
For PR validation, see [trust and rollout boundaries](#trust-and-rollout-boundaries).

The optional publisher uses the `target` repository resource metadata. Keep its
alias and `advancedsecurity.publish.repository` in sync when adapting the YAML. This is
Microsoft's [explicit multi-repository publishing mechanism](https://learn.microsoft.com/en-us/azure/devops/release-notes/2025/sprint-253-update#multi-repository-publishing-scenarios-supported-for-github-advanced-security-for-azure-devops).
Full and diff results use separate categories, preserving the full-scan baseline.
A diff result covers only the selected changes. Use full scans to track the
repository baseline over time.

## Results and failures

The `codex-security` pipeline artifact contains `result.json`, available
`report.md`, `scan-manifest.json`, and `findings.json`, plus `results.sarif` after a
successful export. Check the JSON/report for findings, scope, runtime, and
usage. Scope exclusions and deferred investigations do not fail the scan or
bypass the findings policy; exit `2` indicates an execution error.

Download the artifact to read scan progress and errors in `scan.log` and,
if export ran, its output in `export.log`. Keep both CLI streams out of the
task log. Do not print or replay these files into another task log.
When updating a copy of the template, include the scan, export, staging, and
publication steps together. The scan creates a fresh private report directory
directly under the agent’s temporary directory. Keep it exclusive to this job.
Staging skips linked scan reports and checks the existing diagnostics and SARIF
before either publisher runs. Unexpected files or links in the report directory
stop publication, including after a failed scan.

| Scan exit     | Pipeline behavior                                                                                    |
| ------------- | ---------------------------------------------------------------------------------------------------- |
| `0`           | Completed scan; export SARIF and retain reports.                                                     |
| `1`           | Severity policy failed; still export SARIF and retain reports, but keep the job failed.              |
| Other nonzero | Execution failed or was interrupted; retain available reports without exporting or publishing SARIF. |

An export or publishing failure also fails the job. Cancellation skips the
post-scan steps, so artifacts are not guaranteed for canceled runs. Native
publishing waits for processing. On your first live run, verify the target
repository and commit, OIDC trust, permissions, model access, and SARIF ingestion.

## Trust and rollout boundaries

- Restrict who can edit or queue this privileged pipeline and use its AWS service
  connection. Treat scanned code and model output as untrusted. OIDC avoids
  long-lived keys; it does not make running untrusted code with credentials safe.
- The CLI is installed before target checkout, outside the repository, with npm
  lifecycle scripts disabled. Checkout does not persist its credential. The AWS
  task supplies temporary credentials only to the scan step; no PAT or Azure
  access token is explicitly passed to the CLI.
- Reports and diagnostics can contain source excerpts, vulnerability details,
  and other sensitive data. Agent log masking does not apply to artifact files.
  Restrict artifact access and configure your project's pipeline-run retention
  policy. The example excludes raw scan state, transcripts, and authentication
  files.
- For automatic Azure Repos PR checks, configure a target-branch **build validation
  policy** and a PR-aware checkout/pipeline design. YAML `pr:` triggers do not
  enable Azure Repos PR validation. Attaching this manual pipeline unchanged to
  a policy would still scan its configured target ref, not necessarily the PR.
  See [Azure Repos PR triggers](https://learn.microsoft.com/en-us/azure/devops/pipelines/repos/azure-repos-git?view=azure-devops#pr-triggers).
