# Validation providers

AWS Continuum can assess code findings after a Codex scan finishes. The host
sends the findings to AWS and retrieves verdicts and issue scores. The sealed
report, Codex severities, and `--fail-on-severity` result reflect the original
scan. AWS provider work falls outside Codex cost accounting, so `scan --validate`
cannot be combined with a scan cost limit.

## Choose the destination

Run from the Git repository root with AWS CLI v2.38.5 or later installed outside
the checkout, credentials configured, and an AWS Region selected. The Continuum
environment must contain exactly one Git source matching a checkout remote and
no S3 sources. Codex checks the source configuration before submitting, but
cannot verify that the deployed revision matches the scanned source.

Select a trusted [project file](project-configuration.md#validation-provider-settings)
explicitly. Check the AWS account, environment and Region before starting.

```yaml
scan:
  validation:
    provider: continuum
    continuum:
      environment_id: YOUR_ENVIRONMENT_ID
      aws_region: us-east-1
```

AWS receives the repository, finding IDs, titles, summaries, severities, CWEs
when available, and code paths and line ranges. Review these fields for sensitive
information. Posture questions and deferred work are excluded. By default, the
local validation method and summary stay on the host. Set
`include_local_validation: true` under `continuum` only if you intend to send
both in full, including any secrets they contain. Oversized findings fail
individually.

## Start a scan

```sh
codex-security scan . --validate -c codex-security.yaml
```

Bare `--validate` uses the selected provider or the existing Codex validator
if none is configured. `--validate=NAME` selects a validation provider.
`--provider` selects the inference provider. SDK callers can use
[`validate()`](../sdk/typescript/docs/sdk.md#use-a-validation-provider).

For automatic submission, use the packaged plugin or build it from the full
checkout with SDK dependencies installed. Select the project file in scan setup
or name it in your request:

> Scan this repository for security issues using codex-security.yaml.

After you review the destination in setup, the plugin saves it and submits
findings automatically once the scan report is sealed. Rejoining uses the saved
settings.

If the scan was allowed to send local validation text, rejoining by scan ID
alone retains that permission. To retain it when you explicitly select a project
file on rejoin, the file must set `include_local_validation: true` for the saved
provider, environment, Region, and profile. A conflicting or unreadable file
disables automatic submission for the scan, even if the original caller later
completes it. An upload already in progress may finish.

If this happens during a Deep Scan, the rejoin returns a notice immediately.
Rejoin by scan ID alone to wait for the local result. After reviewing the
findings, use `validate --scan` to submit them. A standalone plugin source
build has no AWS provider.

## Review a saved scan before sending

To review findings before submission, run the scan without provider validation.
From the original checkout, find the scan and inspect its occurrence IDs and full
sealed findings. Keep the export private.

```sh
codex-security scans list --json
codex-security scans show SCAN_ID --json
codex-security export --scan SCAN_ID --export-format json --output -
codex-security validate --scan SCAN_ID -c codex-security.yaml OCCURRENCE_ID --format json
```

Pass multiple IDs separated by spaces. **Omitting IDs selects all open
findings.** `--scan latest` selects the repository's latest completed scan across
linked worktrees. Use an explicit scan ID for retries. New submissions require
the registered scan and the original source snapshot. A receipt allows
polling an accepted finding after the checkout changes.

The JSON result includes `schemaVersion`, `scanId`, `status`, and `items`. Check
`status` even when the command exits with code 0: an inconclusive assessment can
still be incomplete. Exit code 1 may mean only one finding failed. Check that
item's `findingId` to see whether AWS accepted the upload.

## Read the results

When a scan completes, Codex writes `validation.md` and `validation.json`
beside the scan report. Treat both as sensitive. Inspect `items` for each
finding's identity, evidence, timestamps, and disposition.

| Question                                  | What to check                                                                                                                                                                                     |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Did AWS accept the finding?               | `itemId` is the local ID. `findingId`, `findingArn` and `submittedAt` identify the acceptance even if polling failed.                                                                             |
| Whose verdict is this?                    | Check `resultScope` with `verdict`. A unique explicit result for the AWS finding gives scope `finding`. Otherwise the verdict can describe the whole `issue`, even if `issueFindingCount` is one. |
| Did the run finish?                       | Read `terminalStatus`, `disposition`, `unavailable` and `statusMessage`. A partial, uncertain or failed run is deferred. A discarded or declined submission is `not_applicable`.                  |
| Does the result establish the exact flaw? | Codex has not independently reproduced the claim. `claimMatch` stays `unknown` and `severityAfter` equals `severityBefore`.                                                                       |
| What did AWS say about the issue?         | `issueVerdict` can differ from a finding verdict. `providerSeverity` is the issue severity. `reachableFromAttacker` describes the issue. An absent value means unknown.                           |
| How old is the evidence?                  | See `validationArtifactId`, `scoringArtifactId` and `freshness`. `joinedValidatedIssue` indicates pre-existing issue validation. A recent timestamp does not establish the deployed revision.     |

Codex checks issue membership and reads validation runs newest first. If
applicable runs share the newest timestamp, Codex defers the verdict. Retry
once a newer run appears. While a finding is being submitted or validated,
only current evidence specific to that finding can end polling.
It skips bundles explicitly for other findings when looking for a member
result. A newer failed or partial run for the issue takes precedence over
an older conclusive member result. A reason labelled `FINDING` comes from
submitted context. `GRAPH`, `CODE` and `INFERRED` distinguish deployment
evidence, source evidence and inference.

An earlier plugin version could mark an assessment complete before AWS
published its score. After upgrading, request completion again if the plugin
marks the saved assessment outdated. Keep the original receipts to resume
without a new upload.

Issue scoring can lag validation. Codex looks for the newest unambiguous
score tied to the same issue, validation artifact and issue verdict. If
scoring is still pending at the deadline, `scoringPending` is true. The
verdict remains visible and the assessment is incomplete. Retry to refresh
the score.

## Resume without starting a new scan

Under `continuum-submissions` in private host state, Codex stores each request
and its token until AWS acknowledges it, then replaces the request body with
a receipt. Retries reuse the token or poll the accepted finding. Keep the
same host state, destination and submitted content. A change to any of these
can create a new AWS finding.

Ask the plugin to show the completed scan by ID. This reads the saved
result without contacting AWS. Check `validation.retryable` before
requesting another attempt.

> Resume supplemental validation for scan SCAN_ID. Show which findings are
> still waiting and which have finished.

Completion retries pending items and keeps finished assessments. If
`status` is `incomplete` and `retryable` is false, check the individual
run statuses before deciding how to proceed.

A missing code location or oversized document sets `invalidInput` on the item.
Codex does not upload that item and skips it on retry. If local validation text
caused the size limit, disable `include_local_validation` and submit the selected
occurrence again. Otherwise, correct the input and rescan. Do not edit sealed
findings.

If a finding loses its issue membership, `issueUnlinked` stays true until
validation confirms the link again. While that flag is set, the displayed issue
ID is the issue reported by the finding; Codex withholds its evidence.

For a CLI retry, repeat `validate --scan` with the same ID, project file
and affected occurrence IDs. Read the new result on stdout. The CLI saves
accepted assessments in private host state for patch and verify. It leaves
the scan's original `validation.md` and `validation.json` unchanged.

A finding still marked `SUBMITTED` may be waiting for a build. For `FAILED`,
open `issueUrl` and check the run or ask AWS privately for worker logs.
Polling cannot restart a failed worker. Keep raw artifacts and logs private.

## Patch and verify a saved occurrence

On the same host, CLI patch and verify-fix and workbench Generate and Verify
can read a saved conclusion without contacting AWS. The workbench keeps its
original submission binding when the CLI validates a subset. For CLI-only
scans, the most recently started validation with an accepted submission
for a single destination takes precedence, even if an earlier request
finishes later. Conflicting destinations or ambiguous evidence can leave
an occurrence without supplemental context.

If AWS moves a finding to another issue, repeat `validate --scan` to
confirm membership and retrieve evidence for that issue. Patch and verify
withhold the old issue's verdict and score once the CLI sees the move.
A conflicting issue in the workbench also prevents selection. Returning
to an earlier issue does not resolve a dispute over its evidence.

If two linked scores share a timestamp, `scoringPending` and
`freshness.scoredAt` identify the conflict. Patch and verify keep the
verdict and withhold issue severity and reachability until a newer score
resolves the conflict.

The model receives a limited set of status and scope fields from protected
host state. The live issue member count stays in the reports. A change in
that count alone does not invalidate a saved verdict. AWS identifiers,
provider free text and proof stay out of the remediation context.
The original finding and its remediation tests remain
the criteria for the fix. Apply uses the recorded patch unchanged.

After an upgrade, an `outdated` result needs an explicit refresh. Repeat
plugin completion or rerun the saved CLI command on the original host.
Older results can identify the accepted submission but cannot supply a
remediation conclusion. Preserve the original state directory when moving
between installations. If a failed refresh reports `admissionConflict`,
remediation skips the occurrence. Restore provider access and repeat plugin
completion to establish the submission identity.

If CLI and plugin results disagree on issue membership, refresh the
entry point reporting `issueUnlinked` before using its assessment for remediation.

## Inspect AWS evidence and patches

Import is optional. Use the same AWS profile and Region and the
`findingId` returned by validation.

```sh
codex-security import continuum ENVIRONMENT_ID --finding-id FINDING_ID --source-root CHECKOUT --format json
```

A bulk import stores one record per AWS issue. To match contributors, set
`issue_arn` to its ARN, `import_json` to the output of
`publish findings --to local --format json`, and `assessment` to the scan's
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

The host uses the AWS credential chain. Keep profiles and custom AWS models
outside the checkout. Allow `GetEnvironment`, `GetIntegration`,
`CreateCodeFinding`, `GetCodeFinding`, `GetCodeIssue`,
`ListCodeIssueArtifacts` and `GetCodeIssueArtifact`. See
[AWS Continuum permissions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_continuum.html)
and the [import guide](scanner-imports/continuum.md).
