# Import Black Duck SCA findings

Use a BOM-6 JSON report of vulnerable components from **one project version**.
Check the Git repository in Black Duck's scan configuration. A project name or
component download URL alone can't identify the scanned repository.

## Try it in Codex

> Preview the Black Duck report at `../reports/blackduck.json` for
> `https://github.com/example/project`. Show me the project version, affected
> packages, advisories, and skipped rows. Stop before saving or publishing.

<a id="quick-start"></a>

## Preview in the terminal

From the repository root, preview a [complete export](#export-the-bom-6-collection)
or an array of original rows for the same version. Replace the path, Git URL,
and source key. The URL must match a comparable local remote when available
or the selected Cloud repository. Reuse the same key for this deployment,
project, and version.

```sh
codex-security publish findings ../reports/blackduck.json --to local --repository . \
  --provider blackduck --source-repository-url https://github.com/example/project \
  --source-key blackduck/deployment-alias/project-id/version-id \
  --dry-run --format json
```

Check `evidence.source_data.projectVersionUrl`, packages, advisory IDs, and
exclusions. Then [save locally or publish to Cloud](README.md#save-or-publish-and-verify).

## Identity and evidence

- Black Duck identifies each occurrence by project version, component version,
  origin, advisory source, and advisory name. Package URLs identify dependencies.
  For example, `pkg:github/owner/repo@tag` names a dependency and its installed
  tag or commit. The Git URL in the command identifies your project.
- `evidence.advisory_ids` starts with `vulnerabilityName`. A second entry can
  name a related vulnerability or link to a Black Duck resource.
- Check the original row for CWEs, matched files, and remediation status. The
  import leaves the Git revision, source location, and fix verification unknown.
- For SDK replay, use provider `blackduck` and keep the reader's repository
  reference. It must match the local findings' repository.

## Export the BOM-6 collection

Use the project version's `vulnerable-components` relation. The
[Black Duck SCA MCP](https://github.com/blackducksoftware/sca-mcp#capabilities)
can locate the version with `search_projects_versions`.
`fetch_project_vulnerabilities` returns a summary and CSV, and `scan` starts a
new scan. Neither supplies the required BOM-6 rows.

Unsupported inputs include aggregate product BOMs, image-only scans, license
violations, global advisory catalogs, BOM-8, Coverity, and Polaris reports.

<details>
<summary>Export all pages with Node.js</summary>

Use Node.js 22.18 or later and save the [export script](../../examples/blackduck/export.mts)
outside the scanned checkout. It uses built-in Node.js modules and rejects redirects
during authentication and pagination. Set `BLACKDUCK_URL` to the deployment's HTTPS URL,
`BLACKDUCK_TOKEN` to a read-only token, and `BLACKDUCK_PROJECT_ID` and
`BLACKDUCK_VERSION_ID` to the project and version UUIDs.

Create a private directory outside the checkout. This example uses
`TMPDIR` or, if unset, `/tmp`. Copy the printed path into the preview command.

```sh
out=$(mktemp -d "${TMPDIR:-/tmp}/blackduck.XXXXXX") &&
  node /private/path/export.mts > "$out/blackduck.tmp" &&
  mv "$out/blackduck.tmp" "$out/blackduck.json" &&
  printf '%s\n' "$out/blackduck.json"
```

Keep the original rows and collection total. If the BOM changes during
pagination, export it again after the scan finishes.

[Example BOM rows from a partial collection](https://github.com/blackducksoftware/hub-client-go/blob/5f78f7257c00fe9cebabf1bf89a6fc36a4d1f095/hubapi/testdata/vulnerableBomComponents.json)

</details>
