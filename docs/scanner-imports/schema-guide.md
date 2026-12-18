<a id="imported-finding-identity-and-evidence"></a>

# What gets saved when you import findings

An import saves the evidence a scanner reported. New local findings start
as `not_assessed`. [Investigate a finding](../agent-workflows.md#choose-a-task)
to check whether it affects your code.

[Find your scanner](README.md#choose-your-scanner) · [Check an import](#verify-local-and-cloud-imports) · [Resume an upload](#retry-a-cloud-submission)

<a id="choose-the-record-and-source-key"></a>

## Record identity and source keys

A source key names a set of reports you plan to import again. For example,
use `github.com/acme/payments/dependabot` for Dependabot alerts from that
repository. Keep the same key when you download a new report. Adding the
date to the key would create separate records for the same alerts.

For a matching local finding, new evidence replaces the previous evidence.
Identical evidence leaves the version unchanged. Findings missing from a
later report stay saved. Check for duplicate IDs if rows were skipped or
the import failed.

| Destination                | What identifies the record                                                                                                                                                                             |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Local workbench            | The checkout path, stored provider, source key and source finding ID. For a repeat import, reuse the exact repository path and source key in the preview.                                              |
| Private Cloud inbox        | The importing owner, provider, source key and vendor occurrence ID. The suggested repository for assessment can change without creating another record. The receipt identifies the private import job. |
| Cloud repository publisher | The destination repository, provider, source key and source finding ID.                                                                                                                                |

<details>
<summary>How each scanner identifies a finding</summary>

| Report                                                                                | What identifies one record                                                                                                                                                               |
| ------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Amazon Inspector](inspector.md), [Endor Labs](endor.md), [SonarQube Cloud](sonar.md) | Inspector finding ARN, Endor Finding UUID or Sonar issue key. Endor native JSON and SARIF use the same UUID.                                                                             |
| [ArmorCode](armorcode.md)                                                             | ArmorCode finding ID within the source key.                                                                                                                                              |
| [AWS Continuum](continuum.md)                                                         | Issue ARN for issue exports. For finding exports, a list summary and a detailed response share the finding ARN.                                                                          |
| [Tenable One](tenable.md)                                                             | Exact Tenable `finding_id` within the local checkout and a stable tenant/asset source key. Use the Code Repository asset UUID in the key.                                                |
| [Tenzai](tenzai.md)                                                                   | Native finding `id` UUID within the local checkout and an application/Test source key. Display IDs are not occurrence IDs.                                                               |
| [Checkmarx SAST](checkmarx.md)                                                        | Checkmarx One uses the similarity ID and result hash. CxSAST scopes the similarity ID and ordered flow to the project and query.                                                         |
| [CrowdStrike](crowdstrike.md)                                                         | FCS IaC rule UUID, file, line, resource type and name, reason and module path. A detection on a new line gets a new ID.                                                                  |
| [ModelScan](modelscan.md)                                                             | Checkout-relative model file, archive member, scanner, module and operator. Moving the file gives a new ID.                                                                              |
| [Wiz](wiz.md)                                                                         | Package occurrence ID, or a SAST, repository-secret or IaC occurrence ID prefixed with its family. Normalized JSONL uses the supplied ID.                                                |
| [GitHub Dependabot](github-dependabot.md), [code scanning](github-code-scanning.md)   | Host, repository, alert family and alert number. Code scanning also includes the selected ref. Two alerts citing one GHSA remain separate.                                               |
| [GitHub advisories](github-security-advisories.md)                                    | Host, repository or global scope, and GHSA ID. This identifies a disclosure. Check installed packages separately.                                                                        |
| [Trivy](trivy.md)                                                                     | Analyzer, advisory, package name, target and package path when available. Use the same source key for a repository, project and branch.                                                  |
| [Snyk Open Source](snyk.md)                                                           | Native CLI JSON distinguishes manifest, package manager, advisory, package name and version, and dependency path. Plugin and SARIF reports use different identities.                     |
| [Snyk monitored project](snyk.md#existing-issues-from-snyk)                           | API origin, organization, project, product and issue key.                                                                                                                                |
| [Black Duck SCA](blackduck.md), [Veracode Static Analysis](veracode.md)               | Black Duck combines project version, component version, origin and advisory identity. Veracode scopes a native issue ID to its API origin, application and context.                      |
| [Semgrep CLI or CI reports](semgrep.md), [OpenGrep](opengrep.md)                      | Semgrep prefers a fingerprint and falls back to rule, path and range. OpenGrep groups traces by rule, path and range. Both store provider `semgrep`. Use a separate OpenGrep source key. |
| [Semgrep Guardian selections](semgrep.md#import-selected-guardian-findings)           | Deployment, repository name, Guardian tool, full ref and exact string ID. Guardian records stay separate from Web API occurrences.                                                       |
| [Semgrep Platform findings](semgrep.md#existing-platform-findings)                    | Deployment, project ID, product, full Git ref and native finding ID. Web API SAST selections and full SAST collections share IDs.                                                        |

For example, importing Endor SARIF after native JSON for the same UUID
can replace a more detailed record with a less detailed one.

</details>

<a id="read-the-right-field"></a>

## Evidence fields

Start with the [standard fields](../../sdk/typescript/schemas/external-findings.schema.json)
under `evidence`. Check `source_data` for scanner-specific details.

| Field                                                      | How to use it                                                                                                                                             |
| ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `title`, `description`, `severity`                         | The title identifies what the scanner reported. An optional description explains the finding. Severity can be `unknown`.                                  |
| `url`                                                      | Open the scanner finding or advisory supplied by the reader. This link can lead to a vendor portal that requires sign-in.                                 |
| `details.repository.url`, `details.file_url`               | Open the source repository or the reported file. A repository link alone does not identify a file or revision.                                            |
| `advisory_ids[]`, `details.weakness_ids[]`, `details.rule` | CVE and GHSA IDs identify vulnerabilities or advisories. CWEs classify weaknesses. A rule ID identifies the scanner check.                                |
| `packages[]`                                               | Compare an observed `installed_version` with the reported `vulnerable_version_range` and `fixed_versions`. An advisory may supply only a range or fix.    |
| `locations[]`, `code_revision`                             | Navigate to a reported repository path and line at the scanned revision when available. `details.code.end_line` extends the first location.               |
| `details`                                                  | Optional context for `sast`, `secret`, `iac` or `advisory` findings. For GHSA, `details.advisory.source` distinguishes repository and global disclosures. |
| `source_data`                                              | The vendor fields retained for this record. Keep the original export when you need scan-wide diagnostics or inventory.                                    |

<details>
<summary>Working with the TypeScript SDK</summary>

Use `listLocalExternalFindings({ repository, id })` to look up a finding.
Pass `record.evidence` and the matching project to
[`security.validate()`](../../sdk/typescript/docs/sdk.md#validate-an-existing-finding).
Your configured model provider returns a separate assessment.

Use finite JSON numbers in evidence and report metadata. Supply integers outside
JavaScript’s safe range as strings to preserve their value. In SDK inputs, use
primitive numbers in plain data fields for predictable JSON exports. Supply
precise decimals as strings if converting a `JSON.rawJSON()` number to a
JavaScript number would round its value.

When you supply normalized findings to the SDK, new imports use their JSON
representation. For example, `new Number(7)` exports as `7`. If its `toJSON()`
returns `9`, the new import uses `9`. The GitHub code-scanning and advisory
readers also apply the Cloud size limit to the evidence they return.

</details>

<a id="operate-the-two-destinations"></a>

## Verify local and Cloud imports

**Local workbench**

Use the repository path from your preview:

```sh
codex-security findings imported /path/to/project
```

Check the source key, finding ID, severity and title. The terminal also shows
the reported packages, the first location, the primary reference and a separate
file link when available. For Trivy and normalized Grype reports, the CLI groups
findings by primary advisory when it can identify one.

If the scanner reported installed, affected or fixed versions, check those
alongside the package names. The CLI shows both the scanner and the stored
provider when they differ, such as OpenGrep and `semgrep`. A rule ID used as
a title can include a short scanner message.

Add `--format json` for all locations and the full saved evidence. Each record
includes `sourceKey`, `sourceFindingId`, `version`, `evidence` and `assessment`.

**Both Cloud destinations**

Cloud limits each finding’s evidence to 256 KiB and 20 levels of nesting.
Check the preview for excluded findings, even if you saved them locally.

**Private Cloud inbox** (`privateImport` in the preview)

Check the upload format, size and digest. The repository is a suggested
assessment target. Verify that `privateJob.status` is `completed`, the counts
cover the selected findings and no errors or unprocessed rows remain.
You can open an inbox finding to assess it and share the assessment later.

If the job reports `source_order_unknown`, pause retries and compare the
incoming evidence with the saved observation. A newer timestamp alone
won’t resolve the conflict. If the preview includes
`privateImport.sourceCheckpoint`, follow the
[Continuum checkpoint instructions](continuum.md#publish-to-your-cloud-inbox).

**Cloud repository** (`requests` in the preview)

The repository publisher batches up to 100 items and 5 MiB per request.
Check each destination and receipt. Review the verified and unacknowledged
counts, failures and version conflicts. Use the source report to inspect
the uploaded evidence. If the repository requires a severity, findings
without one are excluded. You can keep those locally or in a private inbox
when available.

To check either Cloud destination in Codex, [connect the Cloud app](../../sdk/typescript/docs/sdk.md#read-existing-cloud-findings).
Ask for your private import history or the repository’s imported findings.
Use the source and finding IDs from your receipt if the scanner has no filter.

<details>
<summary>Keep reports and logs private</summary>

Import only authorized records. Remove credentials before import.
`evidence.source_data` can contain the entire selected record, including
source snippets and private advisories. Keep reports, previews, results and
saved requests outside the project. In CI, redirect both standard output
and diagnostics to private files for every step.

On macOS or Linux, set `TMPDIR` to a private directory outside the project
before running examples that use `mktemp`. To create a report directory, run
`mktemp -d "${TMPDIR:-/tmp}/report.XXXXXX"`.

</details>

### Retry a Cloud submission

A partial result can include accepted records. Inspect the receipts, item
failures and exclusions. If the connection dropped, Cloud may have accepted a
request before the response was lost.

1. If the interrupted result includes `savedSubmission`, keep that checkpoint.
   Preview the original export with `--dry-run --format json` using the same
   build, state directory, Cloud account, endpoint and import settings.
2. Check `accountId`, `destination` and `resumed` in the preview. If `resumed`
   is true, confirmation continues the saved submission. The repository
   publisher also preserves the original expected versions. If `resumed` is
   false, review the new submission before confirming. If a repository reset
   retired the submission, run another dry run to review the new repository
   and environment.

For a failed or cancelled private job, a fresh preview identifies the previous
job and confirmation starts a new attempt. A lost response from an active job
reuses its original request IDs. After an inbox reset, review the new format,
size and digest before confirming.

With the SDK, repeat the preparation call that created the submission, using
the same options. For `prepareExternalPublication()`, supply the original
export file. For `prepareNormalizedExternalPublication()`, supply the original
`ExternalFindings`. Check `preview.resumed` before calling `publish()`.
For stored findings, reprepare the interrupted source group with its saved selection
and review ID. Its checkpoint belongs to the selected checkout and finding versions.
After a repository reset, the workbench records any acknowledged receipts before
retiring the old request. Review the new destination before publishing again.

**Upgrading from an earlier import client.** Finish pending Cloud submissions with
the CLI or SDK build that created their checkpoints. Keep the original input and
state directory. If the outcome is uncertain, check the private inbox job or
read back the repository’s source reports to identify the accepted findings
before preparing a fresh submission. The current client starts a new approval
for a submission made with the retired checkpoint format.
[Verify an import](README.md#verify-the-import)

See [results and exit codes](../../sdk/typescript/docs/cli.md#results-and-exit-codes)
for cumulative counts and interrupted readback.
