# Import with Codex and publish from the workbench

[Enable the Codex Security plugin](../agent-workflows.md#get-started) and install a compatible `@openai/codex-security` package in the environment where Codex runs. Follow the [CLI quick start](../../README.md#quick-start) or [SDK installation instructions](../../README.md#typescript-sdk), then open the target checkout in Codex. Ask for the findings you want, naming the repository or upstream project and any ref or finding IDs. Codex can collect the findings and save them in your local workbench. To review the findings without saving them, ask Codex for a preview only.

```mermaid
flowchart LR
    Request["Import findings for this checkout"] --> Codex
    Codex -->|Fresh scan| CLI["Installed scanner CLI"]
    Codex -->|Existing upstream findings| Hosted["Authenticated collector, MCP tool or vendor API"]
    Codex -->|Existing scan| File["Saved report or CI artifact"]
    CLI --> Reader["Built-in reader or agent-written parser"]
    Hosted --> Reader
    File --> Reader
    Reader --> Preview["Review scope, findings and exclusions"]
    Preview -->|Save locally| DB[("SQLite workbench")]
    DB --> IDs["Import ID and finding versions"]
```

## Run a scanner or import a saved result

> Run Trivy on this checkout and import its dependency findings.

Codex checks for Trivy, runs it in the selected directory and imports its native report. To preview the same import in a terminal, run these commands from the checkout root. Remove `--dry-run` and confirm to save it.

```sh
reports=$(mktemp -d)
trivy fs --scanners vuln --format json --output "$reports/trivy.json" .
cs findings import "$reports/trivy.json" --provider trivy --source-key acme/payments/fs \
  --repository . --trivy-scan-root . --dry-run --format json
```

> Run Semgrep with `./rules.yml` and import the matches.

Codex can run `semgrep scan --config ./rules.yml --json-output "$reports/semgrep.json" .` and import the report. You can also ask it to import a saved CI artifact. For OpenGrep, the preview includes scanner errors as well as findings. See the [Semgrep](semgrep.md) and [OpenGrep](opengrep.md) format guides.

## Collect existing upstream findings

Run `cs findings collect PROVIDER --help` for the live selectors. The commands
below contact the selected vendor and preview the result locally. Remove
`--dry-run` and confirm to save the findings. A new live request may return
different results. For an exact replay, keep a private JSON export from
`cs import PROVIDER` and use `cs findings import FILE`. For Sonar, use the
capture path returned by the preview. For Tenzai, export with `cs import tenzai` and review the report before importing it.

| What you ask Codex                                                                       | Collector and what happens                                                                                                                                                                                                                                                                                                  |
| ---------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| “Import Continuum issues from environment E for this checkout.”                          | `cs findings collect continuum E --dry-run --format json` requires exactly one Git repository and records it in the report. S3 sources may also be present. [Continuum](continuum.md)                                                                                                                                       |
| “Import GitHub code-scanning alert 17 from acme/payments.”                               | `cs findings collect github acme/payments --github-alert 17 --dry-run --format json` uses the signed-in `gh` CLI to fetch the alert and its instance.                                                                                                                                                                       |
| “Import published repository advisories for acme/payments.”                              | `cs findings collect github-advisories acme/payments --dry-run --format json` uses `gh` to fetch published advisories. For a global advisory, give its exact GHSA ID and use `--github-advisory-source global --github-advisory ID`.                                                                                        |
| “Import monitored Snyk Code issues for project P in organization O into this checkout.”  | `cs findings collect snyk P --org O --snyk-product code --source-repository-url https://github.com/acme/payments --dry-run --format json` uses `SNYK_TOKEN` to page through the Snyk API.                                                                                                                                   |
| “Import the Semgrep Platform SAST backlog for acme/payments on main in deployment acme.” | `cs findings collect semgrep acme/payments --deployment acme --ref refs/heads/main --dry-run --format json` uses the Web API with `SEMGREP_APP_TOKEN` to collect the project and ref.                                                                                                                                       |
| “Import Sonar issue ISSUE_A from project payments on main.”                              | `cs findings collect sonar --sonar-project payments --sonar-branch main --sonar-issue ISSUE_A --dry-run --format json` uses the active `sonar` login. Codex reads the returned capture path and can save it with `cs findings collect sonar "$capture" --yes`. [Sonar capture and Cloud replay](sonar.md#import-and-verify) |

> Import Guardian SAST findings `101` and `103` for acme/payments on `refs/heads/main` in deployment acme.

Codex inspects the connected tools and calls `get_semgrep_sast_findings` with the requested scope, retaining the selected rows and their exact string IDs. For Guardian Supply Chain it calls `get_semgrep_supply_chain_findings`. For the separate hosted Semgrep Platform MCP, it verifies the project’s SCM URL and uses `IssuesService_ListIssues` with the project, ref and SAST IDs. A missing connection or ID is reported. The two services have separate ID namespaces. [Guardian and hosted MCP examples](semgrep.md)

Before saving, compare the preview with your request:

- GitHub: alert numbers and refs, or the advisory's GHSA ID and publication state.
- Snyk and Semgrep: all collected pages belong to the selected project.
- Sonar: issue keys match the capture.
- MCP: the preview contains exactly the requested finding IDs.

## Other scanner inputs

For a saved export, say which checkout and report to use. For an upstream read, identify the account, repository and selection. These requests use the same local preview and import. [All readers and supported report formats](README.md#choose-your-scanner)

| What you say                                                             | What Codex calls or reads                                                                                                         | What to verify                                                                                                                 |
| ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| “Import Dependabot alerts for acme/payments.”                            | Pages through `GET /repos/acme/payments/dependabot/alerts` via the GitHub connection or an authorized REST client.                | Two alerts sharing one advisory retain distinct alert numbers. [Dependabot](github-dependabot.md)                              |
| “Run OpenGrep with rules.yml and import the results.”                    | Runs `opengrep scan` with JSON output and uses the `opengrep` reader.                                                             | A parse error alongside a match remains in `report.errors`; the match records OpenGrep as its scanner. [OpenGrep](opengrep.md) |
| “Scan package.json for Snyk dependency issues.”                          | Runs the signed-in `snyk test --file=package.json` with JSON file output and imports the native dependency report.                | A findings exit code of 1 still produces findings with the reported dependency paths. [Snyk CLI](snyk.md#native-cli-json)      |
| “Import Wiz package occurrences A and B for this repo.”                  | Fetches those occurrences through the connected Wiz tool or reads a detailed package vulnerability export.                        | Compare the stored Wiz occurrence IDs with A and B, including when both share a CVE. [Wiz](wiz.md)                             |
| “Get Inspector findings for this Code Security repository in us-east-1.” | Runs `aws inspector2 list-findings` for the account and exact `CODE_REPOSITORY` resource.                                         | Only eligible repository findings appear, identified by finding ARN; EC2 findings are excluded. [Inspector](inspector.md)      |
| “Import Continuum finding F from environment E.”                         | Collects the detailed finding and linked PATCH artifacts for the verified repository.                                             | Match the stored ARN and any `source_data.patches` to the AWS finding and issue artifacts. [Continuum](continuum.md)           |
| “Import this Black Duck project version’s vulnerable components.”        | Reads the complete BOM-6 collection for that version and verifies the Git repository.                                             | The stored `source_data.projectVersionUrl` identifies the selected version. [Black Duck](blackduck.md)                         |
| “Import completed Checkmarx scan S for payments.”                        | Exports Checkmarx One JSON with `cx results show`, or reads the self-managed CxSAST scan’s XML.                                   | The retained scan ID is S and the result’s ordered path nodes match the export. [Checkmarx](checkmarx.md)                      |
| “Get Endor Findings A and B from this project and namespace.”            | Filters `endorctl api list --resource Finding` to the project, scan context and requested UUIDs.                                  | The preview contains both requested finding UUIDs once. [Endor Labs](endor.md)                                                 |
| “Import Veracode STATIC policy flaws for application A.”                 | Reads the application’s Findings API pages for `scan_type=STATIC`, retaining pagination and application links.                    | A flaw on the last page retains its native `issue_id` and application URL. [Veracode](veracode.md)                             |
| “Import Tenable findings A and B from this Code Repository asset.”       | Uses the Inventory export or existing CSVs, selects the asset and finding UUIDs, and checks the Git remote before saving locally. | Only A and B belong to the import. Check the connected repository before publishing. [Tenable One](tenable.md)                 |
| “Import these Tenzai Test findings for this checkout.”                   | Reads the per-Test JSON export, retains native evidence and checks the declared source repository against a Git fetch remote.     | Select one Test's findings for this repository. Check the Cloud repository before uploading. [Tenzai](tenzai.md)               |
| “Import this ModelScan report for this checkout.”                        | Reads the saved report and resolves model paths against the checkout with the matching Git fetch remote.                          | Each finding names an existing model file. ModelScan imports are local-only. [ModelScan](modelscan.md)                         |

For a fresh scan, check the manifest path and installed version for Trivy, or the rule ID and source line for Semgrep. A CI artifact reports the line recorded at scan time, which may differ from the current checkout.

## Import an unfamiliar format

> Import this AcmeScanner JSON for acme/payments. Use its occurrence keys and show me any rows you skip.

Codex can inspect sample records and write a parser for a format without a built-in reader. Review its preview for stable occurrence IDs, evidence, and excluded rows. Custom providers support local imports only.

The parser returns `{ read, findings, excluded }`, with a string `source_finding_id` and evidence for each finding. Codex passes that result to `prepareNormalizedLocalImport(data, { provider, sourceKey, repository, sourceRepositoryUrl })`, reviews `.preview`, and calls `.import()` to save it. A nonempty import records its members, including findings already stored at the same version. See the [SDK import contract](../../sdk/typescript/docs/sdk.md#import-external-findings).

## Publish in a later session

To publish a whole import from the terminal, run these commands in the original
checkout. Replace `IMPORT_ID` with the ID for the source and timestamp you want,
and use your connected Cloud repository URL or ID.

```sh
cs findings imports --format json
cs findings upload --import-id IMPORT_ID \
  --repository https://github.com/example/project --dry-run --format json
```

Review the account, repository, evidence and exclusions. Remove `--dry-run`
and confirm to upload. You can delete the vendor export after saving it
locally. If a later import changes a selected finding, the old batch stops
before uploading. Select a current batch and review it again.

For a subset or multiple sources, ask Codex to select exact finding versions.

> Publish the high-severity findings from my Trivy and Semgrep imports for acme/payments to its connected Cloud repository.

Codex uses the import history and the requested severity to select stored finding IDs and versions. You can also give it an import ID to select the whole batch. The vendor login and original report are no longer needed. Codex calls `prepareStoredFindingsPublication(selection, { repository: cloudRepository })` and shows the destination, source groups, evidence and exclusions. A group is one provider and source key. Cloud eligibility depends on the provider, selected evidence and destination.

```mermaid
flowchart LR
    DB[("Workbench")] --> Pins["Select import or exact finding versions"]
    Pins --> Preview["Preview groups and exclusions"]
    Preview --> Approval["User confirms the displayed upload"]
    Approval --> Group["Publish each approved source group"]
    Group -->|Acknowledged| Receipt["Record receipt against local versions"]
    Group -->|Connection lost| Retry["Reopen that group's selection and checkpoint"]
    Retry -->|Same approved review ID| Group
    Retry -->|Changed preview| Preview
```

You can confirm the displayed groups together. Codex retains each approved group’s `.selection` and `.reviewId` and calls `group.publish(savedReviewId)`. If a later group is interrupted, it reopens that group and resumes the existing submission. Completed groups keep their receipts. A changed selection or destination requires reviewing the new preview.

To preview an existing report for upload from the terminal, run `cs findings upload FILE --provider PROVIDER --source-key KEY --repository CLOUD_REPO --dry-run` with the report's scanner options. Remove `--dry-run` and confirm to publish. For a Codex Security CSV or JSON export of a completed scan, `cs scan import FILE` saves it in scan history. [CLI input choices](README.md#choose-your-input)

## For contributors: test the import workflow

After [installing the pinned dependencies](../../sdk/typescript/TESTING.md#install-dependencies) and building the SDK and bundled plugin, run these tests from the repository root. Use a disposable checkout and private state directory. The publication tests start a local HTTP server and use SQLite.

**Local import and selection.** Import the same evidence twice: expect two import IDs and the same finding version. Changing the evidence must invalidate the earlier selection. Also check checkout identity, missing occurrence IDs, and conflicting repositories.

```sh
(cd plugins/codex-security/mcp-app && node --experimental-strip-types --test tests/test_external_findings.ts tests/test_workbench_findings.ts)
(cd sdk/typescript && bun test --timeout 60000 tests-ts/local-finding-report.test.ts tests-ts/semgrep-platform-collector.test.ts tests-ts/semgrep-guardian-findings.test.ts)
```

**Publish and resume.** Import Trivy and Guardian findings, delete the source files, and preview a selection across both imports. Drop the response after the server accepts the second group, then resume with that group's original approval. Check that the first group was sent only once, the second receives its receipt, and unselected findings have no receipts. Change the destination or remote version and verify that the old approval fails before upload.

For each Cloud-supported reader, compare the native report preview from `prepareExternalPublication` with the stored import preview from `prepareStoredFindingsPublication`. Use the same destination and source key. Check occurrence IDs, evidence, report metadata, and exclusions. Publish to a disposable destination and verify a receipt for each accepted local version. Check the exclusion reason and zero uploads for local-only providers.

```sh
(cd sdk/typescript && bun test --timeout 60000 tests-ts/external-findings-publish.test.ts tests-ts/stored-finding-projection.test.ts tests-ts/stored-native-private-report.test.ts tests-ts/sonar-import.test.ts)
```

**Codex and CLI.** Ask Codex to select one finding ID from an MCP response with two. Check the tool call, repository, and ref, then verify the saved import contains just that finding in a fresh process. For a fresh scan, check the scanner invocation. For a custom parser, check occurrence IDs and exclusions. See the [runnable import example](../../examples/normalized-import/README.md) and [workflow routing evaluation](../../evals/workflow-routing/README.md).

```sh
node --experimental-strip-types --test evals/workflow-routing/test_*.mts
(cd sdk/typescript && bun test --timeout 60000 tests-ts/cli-help.test.ts tests-ts/cli-external-imports.test.ts tests-ts/cli-local-import.test.ts tests-ts/cli-stored-import.test.ts)
```
