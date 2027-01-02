# Validation providers

After a scan, assess exploitability with AWS Continuum, test a running
application with Tenzai, or compare both. The sealed report, Codex severities,
and `--fail-on-severity` result reflect the original scan.

To investigate a findings file, CVE or package against your checkout, use the
[validation guide](../sdk/typescript/docs/validation.md).

## Choose the destination

In a [trusted project file](project-configuration.md#validation-provider-settings),
keep the sections you need and replace the example values.

```yaml
scan:
  validation:
    continuum:
      environment_id: YOUR_ENVIRONMENT_ID
      aws_region: us-east-1
    tenzai:
      application_id: 30000000-0000-4000-8000-000000000001
      target_url: https://staging.example.com/
```

- **Continuum** requires AWS CLI v2.38.5 or later outside the checkout and
  [AWS permissions](#aws-permissions). Verify the account, Region and environment.
  Run at the Git root. Codex checks that the environment has exactly one Git
  source matching a checkout remote and no S3 sources. It cannot verify that
  the deployment matches the scanned revision.
- **[Tenzai](tenzai-validation.md)** requires a registered target and a service
  account token. **Each new Test costs money and exercises the deployment.**
  Explicitly select the file and open occurrence IDs.

## Review a saved scan before sending

Run `codex-security scan .` or use a completed scan. From the original checkout,
check the occurrence IDs and review the full export before sharing findings.
The summary can truncate sensitive text. Keep exports private.

```sh
codex-security scans list --json
codex-security scans show SCAN_ID --json --full-output
codex-security export --scan SCAN_ID --export-format json --output -
```

Continuum receives the repository, IDs, titles, summaries, severities, CWEs
and code locations. [Local validation text](project-configuration.md#validation-provider-settings)
is opt-in. The [Tenzai payload](tenzai-validation.md#review-and-submit) includes
attack details. Both can contain secrets.

Choose one provider per call. `--provider` overrides `scan.validation.provider`
and is required without a default. Separate open `occ_…` IDs with spaces.
**Omitting IDs sends all open findings to Continuum. Tenzai requires IDs.**

```sh
codex-security validate --scan SCAN_ID -c codex-security.yaml --provider continuum OCCURRENCE_ID --format json
codex-security validate --scan SCAN_ID -c codex-security.yaml --provider tenzai OCCURRENCE_ID --format json
```

New submissions require the original checkout and source snapshot.
For submissions, `--scan latest` selects the most recent completed scan in this
worktree. With `--history` it spans linked worktrees. Use exact IDs to select a
scan from another worktree or for retries and comparisons.

## Compare saved assessments

```sh
codex-security validate --scan SCAN_ID --history OCCURRENCE_ID --format json
```

History reads private host state offline. Leave out `-c` and `--provider`.
Omit IDs for the whole scan, including closed findings. For each occurrence,
`items[].history` lists accepted CLI snapshots and the current matching
Continuum plugin result chronologically. Identical snapshots keep the latest
request. Protect target URLs and provider IDs in the output.

Match on `scanId` and local `itemId`. The remote `findingId` identifies an AWS
finding or Tenzai Test. If verdicts disagree, check issue scope, test credentials
and deployed revision. Neither service proves which revision is running.

## Start a scan

Submit reported findings to Continuum after sealing, excluding posture
questions and deferred work.

```sh
codex-security scan . --validate=continuum -c codex-security.yaml
```

On `scan`, `--provider` selects inference. Bare `--validate` uses the configured
default or, without a `scan.validation` section, the Codex validator. Scan cost
limits exclude provider work and cannot accompany `--validate`. See also
[SDK validation](../sdk/typescript/docs/sdk.md#use-a-validation-provider).

For automatic plugin validation, set `scan.validation.provider: continuum`
and select the file in setup or name it in your request. Use the packaged
plugin or build it with SDK dependencies. Standalone source builds lack the
AWS provider.

> Scan this repository for security issues using codex-security.yaml.

Rejoin by scan ID alone to keep the saved settings. If the scan can share
local validation text and you select a file again, the file must still set
`include_local_validation: true` for the saved provider, environment, Region,
and profile. An unreadable or conflicting file disables automatic submission
for that scan, even for the original caller. An upload underway may finish.

If this happens during a Deep Scan, the plugin returns a notice immediately.
Rejoin by ID to wait for local results, then submit selected findings with
`validate --scan`.

## Read the results

`validate --scan` writes to stdout. The JSON result includes `schemaVersion`,
`scanId`, `status`, and `items`. Check `status` even on exit 0, which can mean
`incomplete`. Exit 1 may mean only one finding failed. Check that item's
`findingId` before retrying. See [Tenzai verdicts](tenzai-validation.md#results-and-retries).

Automatic Continuum validation saves sensitive `validation.md` and
`validation.json` beside the report. Inspect each JSON item.

| Field                                                       | Interpretation                                                                                                                                   |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `findingArn`, `submittedAt`                                 | AWS accepted the finding even if polling failed.                                                                                                 |
| `resultScope`, `verdict`                                    | Only an explicit member result has scope `finding`. An `issue` can have just one member.                                                         |
| `terminalStatus`, `disposition`                             | Partial, uncertain or failed runs are deferred. Most declined or discarded findings are `not_applicable`. See `unavailable` and `statusMessage`. |
| `claimMatch`                                                | Stays `unknown`. Codex has no independent reproduction.                                                                                          |
| `issueVerdict`, `providerSeverity`, `reachableFromAttacker` | Describe the issue. The finding verdict may differ. Missing reachability means unknown.                                                          |
| `validationArtifactId`, `scoringArtifactId`, `freshness`    | Identify and date the evidence. `joinedValidatedIssue` indicates existing issue validation.                                                      |
| `reasons[].basis`                                           | `FINDING` cites submitted context, `GRAPH` deployment evidence, `CODE` source and `INFERRED` inference.                                          |

Codex checks membership and uses the newest applicable run, even after an
earlier success. Ties defer the verdict. During validation, only current
finding-specific evidence can end polling.

When AWS discards a finding as a duplicate of an open issue, Codex can report
the verdict of the issue named by `duplicateOfIssueId` even if its member list
omits the finding. Other issue links still require membership.

## Resume without starting a new scan

Repeat the Continuum command for pending IDs. The host retains requests and
tokens in `continuum-submissions` until AWS acknowledges them. Retries reuse the
token or poll the receipt. Accepted findings can be polled after local edits.
Changing state, content or destination can create a new finding. Saved reports
stay unchanged. See [paid Test retries](tenzai-validation.md#results-and-retries).

The plugin can show saved results offline by ID. When `validation.retryable`
is true, ask it to retry pending items. It keeps finished assessments.

> Resume supplemental validation for scan SCAN_ID. Show pending and finished findings.

If `status` is `incomplete` and `retryable` is false, check each item's status
before deciding how to proceed.

| Continuum status    | Next step                                                                                                                                                                                  |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `invalidInput`      | No upload. If local text exceeded the limit, disable `include_local_validation` and resubmit the occurrence. Otherwise fix missing locations or oversized documents and rescan.            |
| `SUBMITTED`         | Check whether AWS is waiting for a build.                                                                                                                                                  |
| `FAILED`            | Inspect `issueUrl` or request private AWS worker logs. Polling cannot restart a worker.                                                                                                    |
| `scoringPending`    | Retry for a unique score matching the issue, validation artifact and verdict. Ties set `freshness.scoredAt`. Remediation withholds issue severity and reachability until scoring resolves. |
| `issueUnlinked`     | Refresh the CLI or plugin reporting lost membership. Issue evidence stays withheld until confirmed. A return alone cannot resolve disputes.                                                |
| `outdated`          | Repeat plugin completion or the original command. Keep host state across upgrades. Older records establish submission identity only.                                                       |
| `admissionConflict` | Restore provider access and repeat plugin completion.                                                                                                                                      |

## Patch and verify a saved occurrence

CLI `patch` and `verify-fix` use local `validationAssessments` for status, scope
and freshness, as do workbench Generate and Verify. External IDs, proof
and provider prose stay on the host. The original finding and remediation
tests define success. Apply uses the recorded patch unchanged.

Continuum keeps the workbench submission binding through partial CLI retries.
CLI-only scans use the latest accepted request by start time. Conflicting
destinations or ambiguous evidence can prevent selection. [Tenzai evidence](tenzai-validation.md#results-and-retries)
applies only to the tested deployment.

## Inspect AWS evidence and patches

Use the validation `findingId`, AWS profile and Region for optional import.

```sh
codex-security import continuum ENVIRONMENT_ID --finding-id FINDING_ID --source-root CHECKOUT --format json
```

Bulk import stores one record per issue ARN. To list contributors, set
`issue_arn` to that ARN, `import_json` to the saved output of
`publish findings --to local --format json`, and `assessment` to
`validation.json` or saved validation output.

```sh
jq -r --arg issue "$issue_arn" --slurpfile validation "$assessment" '
  .findings[] | select(.sourceFindingId == $issue)
  | (.evidence.source_data.findings[]?.findingArn // empty) as $arn
  | $validation[0].items[] | select(.findingArn == $arn)
  | [.findingArn, .itemId] | @tsv
' "$import_json"
```

## AWS permissions

Keep AWS profiles and custom models outside the checkout. The AWS credential
chain must allow `GetEnvironment`, `GetIntegration`, `CreateCodeFinding`,
`GetCodeFinding`, `GetCodeIssue`, `ListCodeIssueArtifacts` and
`GetCodeIssueArtifact`. See [AWS permissions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_continuum.html)
and [import permissions](scanner-imports/continuum.md).
