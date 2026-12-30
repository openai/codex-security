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
| Saved vendor report            | `codex-security publish findings FILE --provider PROVIDER --source-key KEY --repository . --to local --dry-run` previews the evidence. Remove `--dry-run` to save it.  |
| Saved workbench import         | From the original checkout, run `codex-security publish findings --import-id ID --to cloud --repository CLOUD_REPO --dry-run` to preview the saved versions.           |
| Codex Security findings export | `codex-security scan import FILE` saves findings from a .csv or .json file as a completed scan. Use `--input-format` for other filenames and `--json` for JSON output. |
| Live provider                  | `codex-security import --help` lists the Continuum, GitHub, Semgrep, Snyk, Sonar and Tenzai collectors. The Sonar collector can also replay its saved capture.         |

## Choose your scanner

The `--provider` value selects the reader for a saved report. Run
`codex-security publish findings --help` to list the readers in your installed
CLI. The guides cover local and Cloud imports unless the table says otherwise.

| Guide                                                       | `--provider`  | Supported input                                                                 |
| ----------------------------------------------------------- | ------------- | ------------------------------------------------------------------------------- |
| [Amazon Inspector](inspector.md)                            | `inspector`   | Inspector2 `ListFindings` JSON for one Code Security repository                 |
| [Apiiro](apiiro.md)                                         | `apiiro`      | SAST, OSS or secrets risk pages for one repository (local only)                 |
| [ArmorCode](armorcode.md)                                   | `armorcode`   | Findings API JSON for one repository (local verified, Cloud unverified)         |
| [AWS Continuum](continuum.md)                               | `continuum`   | Code issues with linked evidence, or saved findings and patches                 |
| [Black Duck SCA](blackduck.md)                              | `blackduck`   | BOM-6 vulnerable components for one project version                             |
| [Checkmarx SAST](checkmarx.md)                              | `checkmarx`   | Checkmarx One CLI JSON or self-managed CxSAST XML for one scan                  |
| [CrowdStrike](crowdstrike.md)                               | `crowdstrike` | FCS CLI 4.x IaC scan JSON from the scanned checkout                             |
| [Endor Labs](endor.md)                                      | `endor`       | Native Finding JSON, or self-contained `endorctl` SARIF with finding UUIDs      |
| [GitHub code scanning](github-code-scanning.md)             | `github`      | Alerts selected for one repository and Git ref                                  |
| [GitHub Dependabot](github-dependabot.md)                   | `github`      | Dependency alerts exported from one repository                                  |
| [GitHub Security Advisories](github-security-advisories.md) | `github`      | Selected repository or global advisories                                        |
| [Grype](grype.md)                                           | `grype`       | Native `grype -o json` directory, SBOM or image scan (local only)               |
| [ModelScan](modelscan.md)                                   | `modelscan`   | Saved model-file JSON report from a checkout-relative scan (local only)         |
| [OpenGrep](opengrep.md)                                     | `opengrep`    | Native scan JSON, optionally gzip-compressed                                    |
| [Semgrep](semgrep.md)                                       | `semgrep`     | CLI/CI JSON, SARIF, selected Guardian findings, or Platform Web API reports     |
| [Snyk](snyk.md)                                             | `snyk`        | CLI JSON, plugin exports, SARIF, or monitored Code and Open Source issues       |
| [SonarQube Cloud](sonar.md)                                 | `sonar`       | Issues selected with the signed-in Sonar CLI, or saved issue-search pages       |
| [Tenable One](tenable.md)                                   | `tenable`     | Selected Code Repository inventory findings                                     |
| [Tenzai](tenzai.md)                                         | `tenzai`      | Per-Test CLI JSON with native finding identities and evidence (local only)      |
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
JSON, JSONL and CSV reports can be UTF-8, or UTF-16 with a byte order mark as
saved by `>` in Windows PowerShell 5.1. Checkmarx One JSON must be UTF-8.

**In the terminal**, preview a saved report offline with `--to local --dry-run`.
Add `--format json` to see every finding and exclusion. If [Trivy](trivy.md)
scanned the whole checkout, run this from its root with your report path and
[source key](schema-guide.md#record-identity-and-source-keys).

```sh
codex-security publish findings ../reports/trivy.json --provider trivy \
  --repository . --trivy-scan-root . --source-key example/project/main \
  --to local --dry-run --format json
```

Check that the manifest paths and package versions match your checkout.
For repeat local file imports, reuse the preview's exact `repository` and
`source.source_key` to update matching findings.

**In Codex**, [enable the Codex Security plugin and start a new chat](../agent-workflows.md#get-started).
Use your configured model to preview the same report.

> Preview `../reports/trivy.json` for this whole checkout. Show affected packages
> and versions. Explain any exclusions. Stop before saving or publishing.

If you selected specific findings, compare the preview with your selection.
Check for missing, duplicate or unexpected occurrences. For OpenGrep and ModelScan, check
`report.errors` as well as exclusions, even when the findings list is empty.

## Save or publish and verify

These steps cover `publish findings`. For `import sonar`, [use the capture
from the preview for your destination](sonar.md#import-and-verify).

**Save locally.** Remove `--dry-run` and confirm. In automation, use `--yes`
after reviewing the preview.

**Send to Cloud.** Check the [scanner table](#choose-your-scanner) for local-only
readers. For a saved batch, run from the original checkout and pass
`--import-id ID` using the ID from the local import. Omit the file and reader
options. For a report file, keep the file, provider, source key and scanner
options from the local preview. Set `--to cloud` and pass the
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

If `publish findings` stops and returns `savedSubmission`, [resume from that checkpoint](schema-guide.md#retry-a-cloud-submission).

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
