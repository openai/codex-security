# Import Black Duck SCA findings

Export the vulnerable components from the bill of materials for one Black Duck
SCA project version. Request the BOM-6 JSON format. In the scan configuration,
verify which Git repository the version represents. A project name or component
download URL alone can't establish that link. [Export the collection](#export-the-bom-6-collection).

## Quick start

From the matching checkout, choose a saved report or export one.

**Saved report.** Set `report` to the complete BOM-6 collection. For a selection,
use an array of native rows that each identify the same project version.

```sh
report=/private/path/blackduck.json
```

**Export from Black Duck.** Use a read-only token and the
[BOM-6 export below](#export-the-bom-6-collection). Run it in the same shell
to set `report`.

**Preview the report.** Use the verified Git URL for `--source-repository-url`.
It must match a comparable local remote when available, or the selected Cloud
repository. Replace the source key with one for your deployment, project and
version.

```sh
codex-security publish findings "$report" --to local --repository . \
  --provider blackduck --source-repository-url https://github.com/example/project \
  --source-key blackduck/deployment-alias/project-id/version-id \
  --dry-run --format json
```

In each finding's `evidence`, check `source_data.projectVersionUrl`,
`packages` and `advisory_ids`. Review any excluded rows. Reuse this key for
later exports of the same project version.
[Save locally or publish to Cloud and verify the result](README.md#save-or-publish-and-verify).

## Identity and evidence

The project version, component version, origin, advisory source and advisory
name identify each occurrence. Package URLs and origin coordinates identify
the package. For a GitHub dependency, a `pkg:github/owner/repo@tag` package URL
supplies the dependency's owner, repository name and installed tag or commit.
`--source-repository-url` identifies the repository Black Duck scanned.
The first entry in `evidence.advisory_ids` is `vulnerabilityName`. A second
entry identifies the related vulnerability, exactly as Black Duck reported it.
If that entry is a URL, it points to a Black Duck resource.

Look in the original row for CWE, matched-files links and remediation
status. The reader leaves fix verification, Git revision and source location
unknown.
Aggregate product BOMs, image-only scans, license violations and global
advisory catalogs fall outside this import.

For SDK replay, use the `blackduck` provider and keep the repository reference
from the reader. It must match the repository on local findings. An opaque ID
or a description alone can't establish repository ownership.

## Export the BOM-6 collection

In the [Black Duck SCA MCP](https://github.com/blackducksoftware/sca-mcp#capabilities),
`search_projects_versions` can locate the project version.
`fetch_project_vulnerabilities` returns a summary and CSV, and `scan` starts
a new scan. To export existing BOM rows, request the project version's
`vulnerable-components` relation with the BOM-6 media type shown below.
This reader requires BOM-6. BOM-8 inventories, Coverity reports and Polaris
reports use other formats.

Use Node.js 22.18 or later and save the [export script](../../examples/blackduck/export.mts)
outside the scanned checkout. It uses built-in Node.js modules and rejects redirects
during authentication and pagination. Set `BLACKDUCK_URL` to the deployment's HTTPS URL,
`BLACKDUCK_TOKEN` to a read-only token, and `BLACKDUCK_PROJECT_ID` and
`BLACKDUCK_VERSION_ID` to the project and version UUIDs.

The example creates a private report directory under `TMPDIR` or, if unset, under `/tmp`.

```sh
report=
out=$(mktemp -d "${TMPDIR:-/tmp}/blackduck.XXXXXX") &&
  node /private/path/export.mts > "$out/blackduck.tmp" &&
  mv "$out/blackduck.tmp" "$out/blackduck.json" &&
  report="$out/blackduck.json"
```

Keep the original rows and collection total. If the BOM changes during
pagination, export it again after the scan finishes.
[Example BOM rows from a partial collection](https://github.com/blackducksoftware/hub-client-go/blob/5f78f7257c00fe9cebabf1bf89a6fc36a4d1f095/hubapi/testdata/vulnerableBomComponents.json)
