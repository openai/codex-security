# Imported finding identity and evidence

A finding's identity determines which record a repeat import updates. Its
evidence fields describe what the scanner observed. For accepted inputs,
repository requirements, and export examples, see the [scanner import guides](README.md).

## Record identity and source keys

Keep the same provider and source key for later exports of the same vendor
project and finding family. For example, use
`github.com/OWNER/REPO/dependabot` for Dependabot alerts. An updated local import
under that key replaces evidence for its existing record. A source key that changes with each export creates another record for the same alert.

| Destination                | What identifies the record                                                                                                                                                                             |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Local workbench            | The checkout identity at its path, stored provider, source key and source finding ID. Repeat imports in the same checkout reuse the finding ID.                                                        |
| Private Cloud inbox        | The importing owner, provider, source key and vendor occurrence ID. The suggested repository for assessment can change without creating another record. The receipt identifies the private import job. |
| Cloud repository publisher | The destination repository, provider, source key and source finding ID.                                                                                                                                |

Each reader derives the source finding ID from the export. The table shows
which changes can give an occurrence a different ID.

| Report                                                                                | What identifies one record                                                                                                                                                               |
| ------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Amazon Inspector](inspector.md), [Endor Labs](endor.md), [SonarQube Cloud](sonar.md) | Inspector finding ARN, Endor Finding UUID or Sonar issue key. Endor native JSON and SARIF use the same UUID.                                                                             |
| [ArmorCode](armorcode.md)                                                             | ArmorCode finding ID (`id`) within the source key.                                                                                                                                       |
| [AWS Continuum](continuum.md)                                                         | Issue ARN for issue exports. For finding exports, a list summary and a detailed response share the finding ARN.                                                                          |
| [Tenable One](tenable.md)                                                             | Exact Tenable `finding_id` within the repository and a stable tenant/asset source key. Use the Code Repository asset UUID in the key.                                                    |
| [Tenzai](tenzai.md)                                                                   | Native finding `id` UUID within the local checkout and an application/Test source key. Display IDs are not occurrence IDs.                                                               |
| [Apiiro](apiiro.md)                                                                   | Apiiro risk `id` within the local checkout and a repository-key source key. Reuse the key for the repository's SAST, OSS and secrets exports.                                            |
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

Repeat local imports replace changed evidence for the same identity. Identical
evidence is unchanged, and records omitted from a later report remain stored.
For example, importing Endor SARIF after native JSON for the same UUID can
remove details from the stored snapshot. If one export contains colliding IDs,
inspect the reader’s exclusions or input error before retrying.

## Evidence fields

Imported records start with `assessment.state` set to `not_assessed`. The
[evidence schema](../../sdk/typescript/schemas/external-findings.schema.json)
defines the fields under `evidence`. Read the normalized fields first. Use the
saved vendor record to investigate a detail the scanner did not expose there.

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

Use finite JSON numbers in evidence and report metadata. Supply integers outside
JavaScript’s safe range as strings to preserve their value. In SDK inputs, use
primitive numbers in plain data fields for predictable JSON exports. Supply
precise decimals as strings if converting a `JSON.rawJSON()` number to a
JavaScript number would round its value. Saved ArmorCode and Tenzai reports
exclude individual findings whose evidence would lose numeric precision.
For example, the ArmorCode reader excludes a numeric ID of `1.0000000000000001`
before it can collide with ID `1`. A lossy number in retained ArmorCode
report metadata stops the whole import. Quote it before importing.

When you supply normalized findings to the SDK, new imports use their JSON
representation. For example, `new Number(7)` exports as `7`. If its `toJSON()`
returns `9`, the new import uses `9`. The GitHub code-scanning and advisory
readers also apply the Cloud size limit to the evidence they return.

## Verify local and Cloud imports

**Local.** Run `codex-security findings imported PATH` with the repository path
from the preview. In a terminal, the list shows the source key and finding ID,
severity and title. It also shows reported packages, the first location,
the primary reference, and a distinct file link when available. Trivy and
normalized Grype findings are grouped by primary advisory when it can be
identified. Installed, affected and fixed package versions appear when the
scanner supplied them. If the reported scanner differs from the stored
provider, both appear (for example, OpenGrep and `semgrep`). A rule-ID title
can include a short scanner message. Pass `--format json` for
all locations and the complete saved evidence. Each record includes
`sourceKey`, `sourceFindingId`, `version`, `evidence` and `assessment`.

Both Cloud destinations limit each finding’s evidence to 256 KiB and 20 levels
of nesting. Check the preview for exclusions even if you saved the report locally.

**Private Cloud inbox.** Check the format, size and digest under
`privateImport` in the preview, then inspect the job receipt for errors and
unprocessed findings. Open a finding in the inbox to assess it and publish
the assessment when you're ready to share it.

Reimporting identical evidence for the same occurrence leaves the saved
observation in place. For `source_order_unknown`, compare the incoming evidence
with the saved observation and pause retries until you resolve the conflict.
A newer scanner timestamp alone won’t resolve it. If the preview includes
`privateImport.sourceCheckpoint`, follow the [Continuum instructions](continuum.md#publish-to-cloud).

**Cloud repository publisher.** Each request holds up to 100 items and 5 MiB.
Each item includes a `source_finding_id` and an `expected_version`.
Check the per-item result for conflicts. The receipt's source-report,
observation and canonical-finding IDs identify Cloud records. Read the source
report for the imported evidence. If this destination requires a known
severity, findings whose scanner reported no severity appear in the preview's
exclusions. The private inbox also accepts unknown severity.

Select only authorized scanner metadata when collecting a report. Exclude
credential values before import. A reader can retain the entire selected record in
`evidence.source_data`. Confirm the destination before publishing.

Reports, output and saved requests can contain source snippets, private
advisories and secret metadata. Keep the export, preview, import result and
readback private. If a job captures terminal output, redirect standard output
and diagnostics for all three commands to private files outside the checkout.
Keep these files out of job logs and public issues.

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
