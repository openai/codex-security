# Import external scanner findings

Preview a report from another scanner and save its findings locally. For
supported report formats, you can also publish to Codex Security Cloud. Use the
CLI directly, or
[ask Codex to collect and import findings](workbench.md) through an available
CLI, API, or MCP connection. Cloud-eligible findings saved locally can be
published later using their stored IDs and versions.

## Choose your input

| Starting point                 | Command                                                                                                                                                                |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Saved vendor report            | `codex-security findings import FILE --provider PROVIDER --source-key KEY --repository . --dry-run` previews the evidence. Remove `--dry-run` to save it.              |
| Saved workbench import         | From the original checkout, run `cs findings imports`, then `cs findings upload --import-id ID --repository REPO --dry-run`.                                           |
| Codex Security findings export | `codex-security scan import FILE` saves findings from a .csv or .json file as a completed scan. Use `--input-format` for other filenames and `--json` for JSON output. |
| Live provider                  | `cs findings collect --help` lists the Continuum, GitHub, Semgrep, Snyk and Sonar collectors. Start with `--dry-run` to preview the local import.                      |

## Choose your scanner

Start with `cs findings import FILE --dry-run` for an offline preview or
`cs findings upload FILE --dry-run` to preview the Cloud destination.
The CLI checks the contents and requests any missing source information.
Use `--source-key KEY --remember-source` on a confirmed import to reuse
the key for later exports to the same path in this checkout. Specify
`--repository` for unattended uploads. [How defaults work](../../sdk/typescript/docs/cli.md#let-the-cli-identify-a-report)

The `--provider` value selects the reader for a saved report. To see which
readers your installed CLI supports, run `codex-security findings import --help`.
The guides cover local and Cloud imports unless a row limits its scope.

| Guide                                                       | `--provider`  | Supported input                                                                 |
| ----------------------------------------------------------- | ------------- | ------------------------------------------------------------------------------- |
| [Amazon Inspector](inspector.md)                            | `inspector`   | Inspector2 `ListFindings` JSON for one Code Security repository                 |
| [ArmorCode](armorcode.md)                                   | `armorcode`   | Findings API JSON for one repository                                            |
| [AWS Continuum](continuum.md)                               | `continuum`   | Code issues with linked evidence, or saved findings and patches                 |
| [Black Duck SCA](blackduck.md)                              | `blackduck`   | BOM-6 vulnerable components for one project version                             |
| [Checkmarx SAST](checkmarx.md)                              | `checkmarx`   | Checkmarx One CLI JSON or self-managed CxSAST XML for one scan                  |
| [CrowdStrike](crowdstrike.md)                               | `crowdstrike` | FCS CLI 4.x IaC scan JSON from the scanned checkout                             |
| [Endor Labs](endor.md)                                      | `endor`       | Native Finding JSON, or self-contained `endorctl` SARIF with finding UUIDs      |
| [GitHub code scanning](github-code-scanning.md)             | `github`      | Alerts selected for one repository and Git ref                                  |
| [GitHub Dependabot](github-dependabot.md)                   | `github`      | Dependency alerts exported from one repository                                  |
| [GitHub Security Advisories](github-security-advisories.md) | `github`      | Selected repository or global advisories                                        |
| [ModelScan](modelscan.md)                                   | `modelscan`   | Saved model-file JSON report from a checkout-relative scan (local only)         |
| [OpenGrep](opengrep.md)                                     | `opengrep`    | Native scan JSON, optionally gzip-compressed                                    |
| [Semgrep](semgrep.md)                                       | `semgrep`     | CLI/CI JSON, SARIF, selected Guardian findings, or Platform Web API reports     |
| [Snyk](snyk.md)                                             | `snyk`        | CLI JSON, plugin exports, SARIF, or monitored Code and Open Source issues       |
| [SonarQube Cloud](sonar.md)                                 | `sonar`       | Issues selected with the signed-in Sonar CLI, or saved issue-search pages       |
| [Tenable One](tenable.md)                                   | `tenable`     | Selected Code Repository inventory findings                                     |
| [Tenzai](tenzai.md)                                         | `tenzai`      | Per-Test CLI JSON with native finding identities and evidence                   |
| [Trivy](trivy.md)                                           | `trivy`       | Native schema-v2 repository or filesystem JSON, optionally gzip-compressed      |
| [Veracode Static Analysis](veracode.md)                     | `veracode`    | Findings API pages for one application's policy flaws                           |
| [Wiz](wiz.md)                                               | `wiz`         | Native JSON, normalized JSONL, or detailed repository package vulnerability CSV |

## Preview a report

[Install the CLI](../../README.md#quick-start) and open the repository the
findings apply to. Keep reports and preview output in a private directory
outside that checkout. To choose where `mktemp -d` creates the directory,
set `TMPDIR` to an existing directory outside the checkout and pass it in the
template, as in `mktemp -d "${TMPDIR:-/tmp}/report.XXXXXX"`. This works on
both macOS and Linux. In CI, redirect stdout and stderr to private files.

**In the terminal**, follow your scanner's guide. Run examples that use
`--repository .` from the checkout root. For a saved report, `findings import`
with `--dry-run` works offline without a Cloud login or model call.
Add `--format json` to see every finding and exclusion.
For repeat local file imports, reuse the preview's exact `repository` and
`source.source_key` to update matching findings.

**In Codex**, [enable the Codex Security plugin and start a new chat](../agent-workflows.md#get-started).
Ask it to preview the report with your configured model.

> Preview `../reports/endor-findings.json` for this checkout. Show me which
> Endor findings the CLI would import and which it would skip. Stop there.

If you selected specific findings, compare the preview with your selection.
Check for missing, duplicate or unexpected occurrences. For OpenGrep and ModelScan, check
`report.errors` as well as exclusions, even when the findings list is empty.

## Save or publish and verify

These steps cover `findings import` and `findings upload`. For `import sonar`, [use the capture
from the preview for your destination](sonar.md#import-and-verify).

**Save locally.** Remove `--dry-run` and confirm. In automation, use `--yes`
after reviewing the preview.

**Send to Cloud.** Check the [scanner table](#choose-your-scanner) for local-only
readers. For a supported Cloud report, keep the file, provider, source key,
and scanner options from the local preview. Run `cs findings upload` and pass the
connected repository URL or Cloud ID to `--repository`, then preview again with
`--dry-run --format json`. See [Cloud setup](../../sdk/typescript/docs/cli.md#preview-and-publish).

Check the account, endpoint, repository, selected findings, and exclusions.
The preview shows where your workspace will store the evidence. A
`privateImport` entry identifies your private inbox and the suggested
repository for assessment. Entries in `requests` identify the repository
environments that will receive the findings. Once you have reviewed the
destination, remove `--dry-run` and confirm.

### Verify the import

For a local import, list the saved findings using the checkout path from the preview.

```sh
codex-security findings imported /path/to/project --format json
```

For a Cloud import, check the receipt for the destination shown in the preview.

| What the Cloud preview shows                      | How to verify the import                                                                                                                                 |
| ------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Private inbox (`privateImport`)                   | Check that `privateJob.status` is `completed` and its counts account for the selected findings, with zero errors or unprocessed rows. Review exclusions. |
| Repository publisher (environments in `requests`) | Check each receipt, the verified and unacknowledged counts, failures, and exclusions.                                                                    |

To inspect published findings in Codex, [connect the Cloud app](../../sdk/typescript/docs/sdk.md#read-existing-cloud-findings)
and ask for imported findings in the destination repository. If the scanner has no
filter in the findings view, use the source and finding IDs from your receipt to
identify the record. For a private import, ask for your private import history.

If the repository publisher requires a reported severity, the preview excludes
findings whose severity the scanner left unknown. You can keep those findings
in a local import or a private inbox when available.

If `findings upload` stops and returns `savedSubmission`, [resume from that checkpoint](schema-guide.md#retry-a-cloud-submission).

## Troubleshoot Semgrep and Snyk collection

If `import semgrep` or `import snyk` stops with HTTP 429, check the vendor's
`Retry-After` value. Wait for that interval, rerun collection, and preview
the complete export before importing it.

## Work with imported findings

New local findings start as `not_assessed`. To check whether one affects your
code, give its evidence and the matching checkout to the [triage workflow](../agent-workflows.md#choose-a-task).
For a dependency alert, [check the installed version and trace the dependency](github-dependabot.md#identity-and-evidence).

With the SDK, look up a local record by its `id` with
`listLocalExternalFindings({ repository, id })`. Pass `record.evidence` and the
matching checkout to [`security.validate()`](../../sdk/typescript/docs/sdk.md#validate-an-existing-finding).
Your configured model provider returns a separate assessment.

See [Imported finding identity and evidence](schema-guide.md) for what each
reader stores and how repeat imports work.
