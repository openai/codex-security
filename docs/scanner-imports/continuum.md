# Import AWS Continuum code issues and findings

Use a Continuum **issue** to review linked findings, severity, exploitability and
available patches together. To investigate one alert, import a **finding**.
Each issue or finding has its own Amazon Resource Name (ARN).

## Try it in Codex

Open the scanned project with [Codex Security enabled](../agent-workflows.md#get-started)
and replace the path with your saved export.

> Preview the AWS Continuum issues in `../reports/continuum.json` for this
> repository. Show me the affected files, available patches and any issues
> you’d skip. Stop before saving or publishing.

<a id="quick-start"></a>

## Preview in the terminal

From the repository root, set `report` to your saved issue export, finding
detail or capture, JSON array of details or captures, or full summary list.
Keep the file in a private folder outside the project.

```sh
report=../reports/continuum.json
```

Need a report? [Export all issues](#export-issues-from-an-environment)
or [collect one finding](#collect-a-finding-with-patches).

### Preview and import

Verify that every record belongs to this repository. Replace the short
environment ID, Git URL and project name with yours. Use a URL without
credentials. Reuse the key for this environment and repository.

```sh
ENVIRONMENT_ID=abc123
repo=https://github.com/example/project
key="continuum/$ENVIRONMENT_ID/example/project"

codex-security publish findings "$report" --to local --repository . \
  --provider continuum --source-key "$key" --source-repository-url "$repo" \
  --dry-run --format json
```

Check the repository, ARNs, file paths and skipped records. The Git URL must
match the issue export. You can omit `--source-repository-url` if the export
already includes it. [Save locally or publish and verify](README.md#save-or-publish-and-verify).

## Collect a report from AWS

Install AWS CLI v2.38.5 or later outside the checkout. Sign in to the AWS
account and Region for the environment. Verify the scanned repository,
including the archive for any [S3 source](https://docs.aws.amazon.com/continuum/latest/userguide/cv-getting-started.html).
Set `ENVIRONMENT_ID` to the short ID. Keep reports outside the checkout.

Both commands use your AWS CLI defaults unless you pass
`--aws-profile PROFILE` or `--aws-region REGION`. Keep profiles, aliases and
custom models outside the checkout. Codex Security runs AWS from its
installation directory with a filtered environment.

<a id="export-findings-for-one-repository"></a>
<a id="export-issues-for-one-repository"></a>

### Export issues from an environment

**This reads every issue in the environment**, including linked findings
and evidence. Only use it if you intend to collect the entire environment.
For a narrower selection, [collect one finding](#collect-a-finding-with-patches).

The environment must have exactly one configured Git repository. The export
records its URL and includes patches if Git is the only source. With additional
S3 sources, verify that every issue belongs to that repository. To include
patches, collect individual findings with the exact AWS source name.

```sh
report=
out=$(mktemp -d "${TMPDIR:-/tmp}/continuum.XXXXXX") &&
  codex-security import continuum "$ENVIRONMENT_ID" --format json > "$out/continuum.tmp" &&
  mv "$out/continuum.tmp" "$out/continuum-issues.json" &&
  report="$out/continuum-issues.json"
```

[Preview the exported file](#preview-and-import) using the `report` path above.

<details>
<summary>AWS permissions for issue exports</summary>

Allow `GetEnvironment`, `GetIntegration`, `ListCodeIssues`, `GetCodeIssue`,
`GetCodeFinding`, `ListCodeIssueArtifacts` and `GetCodeIssueArtifact`.
[AWS Continuum permissions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_continuum.html)

</details>

<a id="collect-a-finding-with-patches"></a>

### Collect one finding with validation evidence and patches

Set `FINDING_ID` to the verified short ID. Run this from the matching
checkout root. Set `AWS_SOURCE_NAME` to the exact source name in AWS,
including for S3-only environments. The command keeps patches with that
name and lists unnamed patches on stderr.

If the environment has one Git repository and no S3 sources, omit
`--repository-name "$AWS_SOURCE_NAME"` to include unnamed patches.
The CLI verifies this with `GetEnvironment`.

```sh
report=
source_root=$(pwd -P)
out=$(mktemp -d "${TMPDIR:-/tmp}/continuum.XXXXXX") &&
  codex-security import continuum "$ENVIRONMENT_ID" --finding-id "$FINDING_ID" \
    --source-root "$source_root" --repository-name "$AWS_SOURCE_NAME" \
    --format json > "$out/continuum.tmp" &&
  mv "$out/continuum.tmp" "$out/continuum.json" &&
  report="$out/continuum.json"
```

If no artifacts match, the export contains the finding detail alone. Retry
failed AWS reads before importing. [Preview the result](#preview-and-import)
with the verified Git URL and the `report` path above.

<details>
<summary>How Codex Security matches evidence and patches</summary>

The collector uses `GetCodeFinding`, `ListCodeIssueArtifacts` and
`GetCodeIssueArtifact`. It may also need `GetCodeIssue` to verify that
the selected finding is the issue’s only contributor.
[AWS issue artifacts](https://docs.aws.amazon.com/continuum/latest/APIReference/API_ListCodeIssueArtifacts.html)
· [Patch fields](https://docs.aws.amazon.com/continuum/latest/APIReference/API_PatchBody.html)

- **Merged issues.** The collector follows the destination issue. If AWS lists
  multiple issue IDs, each patch must carry the destination `issueArn`.
  A missing or mismatched ARN excludes the finding on import or publication
  from local storage. A new normalized SDK publication rejects that selection.
  Recollect the finding. Resuming an interrupted submission preserves the
  approved bytes.
- **Shared issues.** Only an explicit result for this finding can supply
  validation evidence. In `perFindingResults`, the ID must match once with
  verdict `EXPLOITABLE`, `NOT_EXPLOITABLE` or `UNCERTAIN`. The capture keeps
  the matching flow or HTTP proof. For group evidence, [export the issue](#export-issues-from-an-environment).
- **Single-contributor issues.** If AWS provides no breakdown, the capture
  can retain the issue artifact. Review it before publishing because it may
  include historical evidence from other findings. A missing ID in a supplied
  breakdown skips the artifact. For repeated IDs or an unrecognized verdict,
  the collector can keep a recognized overall verdict and artifact descriptor.
  The capture records the verified issue ARN, ID and finding IDs in
  `validationIssue`, stored as `evidence.source_data.validation_issue`.

</details>

## Import individual findings or legacy summaries

For native AWS JSON, choose one of these exports, then
[preview it](#preview-and-import) with the verified Git URL. Prefer details
for locations, mitigation and validation. **A local summary can replace
richer evidence** for the same finding ARN and source key.

<details>
<summary>Export one or more finding details</summary>

In a multi-repository environment, verify each finding’s repository and
[fetch it by ID](https://docs.aws.amazon.com/cli/latest/reference/continuum/get-code-finding.html).
The importer preserves repository prefixes on supplied paths.

```sh
report=
out=$(mktemp -d "${TMPDIR:-/tmp}/continuum.XXXXXX") &&
  aws continuum get-code-finding --environment-id "$ENVIRONMENT_ID" \
    --finding-id "$FINDING_ID" --output json > "$out/continuum.tmp" &&
  mv "$out/continuum.tmp" "$out/continuum.json" &&
  report="$out/continuum.json"
```

Combine saved details only if they share the same environment and repository.

```sh
report=
out=$(mktemp -d "${TMPDIR:-/tmp}/continuum.XXXXXX") &&
  jq -s '.' first-detail.json second-detail.json > "$out/selected.json" &&
  report="$out/selected.json"
```

</details>

<details>
<summary>Export all finding summaries</summary>

Use this only when all findings belong to this repository and you intend
to read the entire environment. Let the AWS CLI
[fetch every page](https://docs.aws.amazon.com/cli/latest/reference/continuum/list-code-findings.html).

```sh
report=
out=$(mktemp -d "${TMPDIR:-/tmp}/continuum.XXXXXX") &&
  aws continuum list-code-findings --environment-id "$ENVIRONMENT_ID" \
    --output json > "$out/continuum.tmp" &&
  mv "$out/continuum.tmp" "$out/continuum.json" &&
  report="$out/continuum.json"
```

</details>

<a id="publish-to-your-cloud-inbox"></a>

## Publish to Cloud

Use the reviewed report, source key and connected repository URL from the
[local preview](#preview-and-import).

```sh
codex-security publish findings "$report" --to cloud --repository "$repo" \
  --provider continuum --source-key "$key" --source-repository-url "$repo" \
  --dry-run --format json
```

Check the account, repository, source ARNs and destination. Remove
`--dry-run` and confirm. [Verify the receipt](README.md#verify-the-import)
against the Continuum ARNs.

<details>
<summary>Update an issue in your private inbox or retry an upload</summary>

Preview a fresh report with the original key. Confirming
`privateImport.sourceCheckpoint` authorizes replacing changed evidence for
the selected ARNs. Match the checkpoint to the one you reviewed. For a new
upload with `--yes`, run a matching preview first. The CLI saves the latest
preview digest per file path in the state directory. Use separate paths for
independent reviews.

If the checkpoint changes or another import updates an ARN, compare the
inbox evidence with a new preview. After a completed job with item errors
and a newer checkpoint, `privateImport.retryOfJobId` identifies that job.
Confirming retries **every selected item**, including previously accepted ones.

For a lost response, [resume the original upload](schema-guide.md#retry-a-cloud-submission)
with its saved checkpoint. Deployments without checkpoints can return
`source_order_unknown` for changed evidence.

</details>

## Identity, evidence, and repeat imports

Reuse the source key to update matching records. Issue imports use
`updatedAt` or fall back to `statusUpdatedAt`. Finding imports use
`statusUpdatedAt` when available. Importing a detail locally updates its
summary. Replaying unchanged evidence in a private inbox preserves the finding.

<details>
<summary>Evidence fields and Cloud limits</summary>

- **Issues.** The main location can include the linked finding’s snippet and
  end line. If the summary is empty, the first linked mitigation supplies
  remediation. `evidence.source_data.findings` retains validation per finding.
  AWS issue verdicts appear in `details.scanner_verdict`, with `MIXED`
  for conflicting issue-level verdicts.
- **Artifacts.** The export retains `issues[].issue.artifacts`. Under
  `evidence.source_data`, `patches` contains patches checked by SHA-256 and
  byte count. Entries in `evidence_artifacts` retain ID, type and available
  `EVIDENCE` signals (`body.prevalidationSignals`) or `VALIDATION_EVIDENCE`
  (`body.validationEvidence` or `body.raw`).
- **Cloud limits.** Cloud shows up to 100 issue locations and up to 100
  structured packages per finding. Full package ranges, AWS status and
  validation stay in `evidence.source_data.finding`.
  Cloud tries to keep linked verdicts, snippets and remediation before
  excluding oversized issues. For individual findings, validation bodies take
  precedence over patches. Omitted bodies show
  `contentOmitted: "cloud_evidence_limit"`. If validation descriptors alone
  exceed the limit, Cloud omits validation metadata and keeps the usual patch
  data. Keep the export for full evidence.
  [AWS detail fields](https://docs.aws.amazon.com/continuum/latest/APIReference/API_GetCodeFinding.html)

</details>

## Use imported evidence in the matching checkout

Set `SOURCE_ARN` to the imported issue or finding ARN and `key` to the
original source key. Use `jq` to select the saved evidence.

```sh
out=$(mktemp -d "${TMPDIR:-/tmp}/continuum.XXXXXX") &&
  codex-security findings imported . --format json > "$out/imported.json" &&
  jq -e --arg arn "$SOURCE_ARN" --arg key "$key" \
    '.findings[] | select(.provider == "continuum" and .sourceKey == $key and .sourceFindingId == $arn) | .evidence' \
    "$out/imported.json" > "$out/finding.json" &&
  finding="$out/finding.json"
```

<a id="score-an-imported-issue"></a>

### Score an imported issue or finding

With the Codex Security plugin enabled, check whether the affected code
is reachable using the AWS evidence.

```sh
codex exec --ephemeral -s read-only \
  "Use \$codex-security:attack-path-analysis to score the imported finding at $finding"
```

To rescore a corresponding finding in a saved scan, set the scan and finding IDs.

```sh
codex-security classify-severity --scan "$SCAN_ID" --finding-id "$CODEX_FINDING_ID" \
  --knowledge-base "$finding"
```

### Patch and verify one finding

Use the evidence file or a single-finding capture. Validate the original
code, then generate a patch using the AWS diff when available.

```sh
codex-security validate "$finding"
codex-security patch "$finding"
```

Review the diff, run regression tests and check the edited checkout with
the same evidence. The result is `fixed`, `still_vulnerable` or `inconclusive`.

```sh
git diff
codex-security verify-fix "$finding"
```

For follow-up validation of Codex Security scans, see [validation providers](../validation-providers.md).
