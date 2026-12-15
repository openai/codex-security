# Import Wiz findings

Import package vulnerabilities, code (SAST) findings, repository secrets or
infrastructure as code (IaC) findings from Wiz JSON or normalized JSONL.
For GitHub repository packages, you can also use a detailed CSV. All three
formats support gzip.

## Try it in Codex

Open the scanned project with [Codex Security enabled](../agent-workflows.md#get-started)
and replace the path with your report.

> Preview the Wiz package findings in `../reports/wiz-packages.json` for this
> repository. Show me the affected packages, versions and any findings you’d
> skip. Stop before saving or publishing.

<a id="quick-start"></a>

## Preview in the terminal

Already have a package report? Skip to the preview. Otherwise, open
**Vulnerability Findings** in Wiz and filter by repository and branch or build.
Choose **Save as → Report**, then **Repository Branch**, **JSON** and
**Detailed** columns. Save the report privately outside the project.

**Preview the report.** From the repository root, replace the path and
`TENANT_ID` with your report path and Wiz tenant ID. Reuse the same
source key for this tenant and finding type across exports and filters.

```sh
report=../reports/wiz-packages.json
codex-security publish findings "$report" \
  --to local --repository . --provider wiz \
  --source-key TENANT_ID/vulnerability-finding --dry-run --format json
```

Check the assets, builds and skipped rows (`excluded`). If you selected specific
findings, check that `findings[].source_finding_id` contains each requested ID
once, with no extras or exclusions. Several findings can share a CVE.
[Save locally or publish to Cloud and verify](README.md#save-or-publish-and-verify).

## Finding formats and IDs

With a Wiz connection, select records by finding ID. If a pull request scan
event lacks IDs, request a detailed export. Raw scan events, summaries and
Wiz Issues use different formats.

| Finding type      | Native JSON                                              | ID in the preview |
| ----------------- | -------------------------------------------------------- | ----------------- |
| Package           | Individual records or `data.vulnerabilityFindings.nodes` | Wiz ID            |
| SAST              | `data.sastFindings.nodes`                                | `sast:<id>`       |
| Repository secret | `data.secretInstances.nodes`                             | `secret:<id>`     |
| IaC               | `data.iacFindings.nodes`                                 | `iac:<id>`        |

Wiz links are optional. An invalid link excludes that row. Package reports use
`portalUrl` in JSON or `WizURL` in CSV. Repository findings use `wizUrl` first,
then `portalUrl`.

<details>
<summary>Combining API or MCP results from multiple pages</summary>

Resolve GraphQL `errors` on **every page**, even pages
with results. Combine selected nodes under their original collection names
in one JSON object. If you need inventory to identify the repository, include
all its nodes under `data.versionControlResources.nodes`. Keep the final page
info per collection.

</details>

## Package vulnerability inputs

<details>
<summary>JSON and JSONL fields</summary>

Supply a detailed report, one finding, an array, a complete named collection
or one package record per line. Keep `id`, `name`, `detailedName`,
`vulnerableAsset.id` and available package, image and repository metadata.
Severity comes from `vendorSeverity`, then `severity`. `NONE` becomes `unknown`.

For GitHub Enterprise, preserve `vulnerableAsset.cloudProviderURL` and either
`nativeType: "github#repositoryBranch"` or both `type: "REPOSITORY_BRANCH"`
and `cloudPlatform: "GitHub"` so the importer can verify the repository.

Only repository-branch paths become code locations. Container and workload
paths stay in the original evidence. External network scans are unsupported.

</details>

<details>
<summary>Detailed package CSV columns</summary>

Include `ID`, `Name`, `DetailedName`, `AssetID`, `WizURL`, `CloudPlatform`
and `CloudProviderURL`. Use GitHub and a repository-branch URL. The repository
must match an available comparable Git remote or the selected Cloud repository,
including when you replay parsed rows as normalized JSONL. A tree URL alone
cannot establish the branch or revision.

Each row uses `ID` and the first available severity from `Severity`,
`VendorSeverity` and `CVSSSeverity`. All cells remain in `source_data.row`,
including extra columns and multiline values. Duplicate headers, malformed
CSV and duplicate IDs among accepted rows stop the import.

</details>

## SAST, repository secrets, and IaC inputs

Use [named collections](#finding-formats-and-ids) to identify each finding
type. You can combine collections in one export. For secrets, select only
resources with `type: "REPOSITORY_BRANCH"`.

Include `repository.url` on each finding or supply matching inventory by
`repository.id`. For secrets, look under `resource.typedProperties.repository`.
The URLs must agree. For Cloud, they must match the connected repository.

<details>
<summary>Example SAST finding with repository inventory</summary>

Keep the inventory node’s `platform`. `GITHUB` enables case-insensitive
repository matching on custom GitHub Enterprise hosts. Duplicate records for
a repository ID must agree on platform and URL. Branch names stay literal.
Use the verified URL for Cloud. Inventory IDs, `providerID`, names and Wiz
UUIDs cannot identify a Cloud repository.

```json
{
  "data": {
    "sastFindings": {
      "nodes": [
        {
          "id": "finding-42",
          "name": "Untrusted query construction",
          "severity": "HIGH",
          "repository": { "id": "source-repository-1" },
          "filePath": "src/query.ts",
          "startLine": 10,
          "endLine": 12
        }
      ]
    },
    "versionControlResources": {
      "nodes": [
        {
          "platform": "GITHUB",
          "repository": {
            "id": "source-repository-1",
            "url": "https://github.com/example/project"
          }
        }
      ]
    }
  }
}
```

</details>

## Preserved evidence

Codex Security keeps the original Wiz node in `source_data`. For named code,
secret and IaC findings, `evidence.details` includes the type, verified
repository, upstream status and available fields for that type.

- **SAST** includes CWEs, the first location’s end line and snippet, scanner
  origin, verdict and remediation.
- **Secrets** include the detector, type, confidence, validation status,
  encryption and management flags, and the commit that introduced the secret.
- **IaC** includes rule IDs and name, first location and match, platform,
  expected and actual content, file link and remediation.

Assess the finding separately from the Wiz verdict. An introduced commit
doesn’t identify the scanned revision, and an IaC resource alone doesn’t prove
deployment. Only an explicit update time sets `source_updated_at` in seconds.
Creation, last-detected and last-seen times stay in `source_data`.

## Convert CSV reports

For SAST, repository secrets or IaC, convert CSV (including gzip) to normalized
JSONL. Use the [prefixed ID](#finding-formats-and-ids), preserve the original
row in `evidence.source_data` and set `evidence.details.kind` and the verified
`evidence.details.repository.url`. Correct missing IDs and severities in Wiz.

- **Secrets.** Request `path` and `lineNumber` explicitly. Keep detector fields
  under `rule` and the introduced commit in `vcsDetails.initialCommitHash`.
  Exclude credential values.
- **IaC.** Include repository and branch metadata, relative `filePath`,
  `startLine`, `endLine`, `rule.id`, `rule.shortId`, `expectedContent`,
  `foundContent` and `matchContent`. An end line requires a start line.

Use one JSON object per line. Here’s a package example.

<!-- prettier-ignore -->
```jsonl
{"source_finding_id":"vendor-finding-42","evidence":{"title":"Vulnerable example package","severity":"high","source_data":{"id":"vendor-finding-42"}}}
```

Use valid UTF-8 throughout. Export integers outside JavaScript’s safe range
as strings. Normalized JSONL preserves the ID you supply.
