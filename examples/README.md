# Examples

| Task                                                               | Example                                                                                                                                                                                                                            |
| ------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Scan an app, inspect a finding, patch it, and verify the repair    | [Invoice Desk walkthrough](invoice-desk/walkthrough.md). Copy only the synthetic app into the scan target.                                                                                                                         |
| Compare code findings with deployed VPC reachability               | [Network reachability sample](network-reachability-sample/README.md) pairs identical vulnerable workers with different security-group and network ACL rules.                                                                       |
| Scan an order API and compare code findings with a mock deployment | [Security workflow sample](security-workflow-sample/README.md) provides three benchmarks: cross-customer order access, reporting SQL injection, and coverage across a synthetic deployment.                                        |
| Supply your own validation test                                    | [Custom validation demo](custom-validation/README.md). Run the local HTTP test on its own or let a model-backed scan invoke it.                                                                                                    |
| Scan pull requests and repositories with GitHub Actions            | [GitHub Actions with Amazon Bedrock](github-actions/README.md) uses AWS OIDC and saves SARIF and readable reports.                                                                                                                 |
| Scan Azure Repos from a central pipeline                           | [Azure Pipelines with Amazon Bedrock](azure-pipelines/README.md) runs manual full or committed-diff scans.                                                                                                                         |
| Import Apiiro risks locally                                        | [Apiiro export guide](../docs/scanner-imports/apiiro.md) shows how to export one repository's risks with the [export helper](apiiro/export.py).                                                                                    |
| Import Tenable One findings locally                                | [Tenable One export guide](../docs/scanner-imports/tenable.md) shows how to select code repository findings.                                                                                                                       |
| Import Trivy and Semgrep Guardian findings offline                 | [Normalized import example](normalized-import/README.md) uses saved reports and a recorded tool response.                                                                                                                          |
| Prepare a ServiceNow AVIT export                                   | [AVIT template](servicenow-avit-template.csv). Replace the synthetic application and assignment values before using it as input to [export findings for ServiceNow](../sdk/typescript/docs/cli.md#export-findings-for-servicenow). |
| Preview findings before publishing to Cloud                        | [Findings CSV template](findings.csv). Add one row per finding and preview the file as shown below.                                                                                                                                |
| Review CEF audit events                                            | [Audit events](audit-events/README.md) shows native records, grouping, and earlier activity as context.                                                                                                                            |
| Monitor a live audit stream                                        | [Live audit events](live-audit/README.md) demonstrates CEF streaming and explicit history across windows.                                                                                                                          |

## Preview a findings CSV

To preview findings for Cloud, copy the header-only [CSV template](findings.csv)
and append this synthetic row. For a scanner's own report format, use its
[provider guide](../docs/scanner-imports/README.md).

```csv
occ_e79cb19591e696572a1c22be,csf_852f90d6e1177502ff113d4a,Archive entry can escape the output directory,The archive writer uses the entry path without checking containment.,high,high,open,,,Validate each destination before writing.,src/extract.py,41,44
```

Keep every column in the template. Leave `close_reason` empty for an open finding.
For a closed finding, use `already_fixed`, `wont_fix`, or `false_positive`. A
`note` is required for the last two reasons and optional otherwise. Leave
`end_line` empty if the location has only a start line.

Replace the path below with your copy. The dry run validates the file and
previews the findings without uploading them.

```bash
codex-security publish scan --to cloud --csv /path/to/findings.csv --dry-run --json
```

See [Publish completed scans](../sdk/typescript/docs/cli.md#publish-completed-scans)
when you are ready to upload.

## npm package

These examples live in the source repository. The npm package includes sample
scan bundles: a [current scan](../plugins/codex-security/examples/completed-scan/)
with a report and manifest, and a [legacy scan](../plugins/codex-security/examples/legacy-completed-scan/)
that references a separate coverage file.
