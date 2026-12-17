<a id="import-tenable-one-code-repository-findings-locally"></a>

# Import Tenable One findings locally

Use findings from one **Code Repository** asset in Tenable Exposure Management
Inventory. Tenable supports local imports only.

## Try it in Codex

> Preview the Tenable selection in `../reports/selection.json` for
> `https://github.com/example/project`. Check the Git remote and show me the
> asset ID, finding IDs and skipped rows. Stop before saving.

<a id="preview-save-and-read-back"></a>

## Preview in the terminal

From the project root, replace the [selection file](#export-the-selection),
URL, tenant alias and asset UUID. Verify the HTTPS clone URL in your source
control system. It must match a Git fetch remote of the project.

```sh
codex-security publish findings ../reports/selection.json --provider tenable \
  --to local --repository . --source-repository-url https://github.com/example/project \
  --source-key TENANT_ALIAS/ASSET_UUID --dry-run --format json
```

Check the finding IDs and any file locations against your selection, then
[save locally and verify](README.md#save-or-publish-and-verify). Reuse the
same source key for later imports.

## Export the selection

Copy the [asset UUID](https://docs.tenable.com/exposure-management/Content/inventory/asset-details.htm)
and finding UUIDs from Tenable. Run the [TypeScript helpers](../../examples/tenable-one/)
from the Codex Security source repository's root with Node.js 22.18 or later.
They use built-in modules and need no package installation.

Choose a directory outside both repositories that you own and only you can
write to. On Linux the helpers keep that directory open through
`/proc/self/fd` and create files with owner-only permissions. Use a new
filename for each export.

```sh
umask 077
reports=/private/path/tenable-export
mkdir -p "$reports"
asset_id=SELECTED_ASSET_UUID
repository_url=https://github.com/example/project
```

Choose **one** method below. Use `$reports/selection.json` as the file in the
[preview command](#preview-save-and-read-back).

### From the Inventory Export API

Set `TENABLE_ACCESS_KEY` and `TENABLE_SECRET_KEY` for a tenant with Inventory
Export API access on `cloud.tenable.com`. The helper rejects redirects.
Repeat `--finding-id` for more findings.

```sh
node examples/tenable-one/download.mts --asset-id "$asset_id" \
  --finding-id SELECTED_FINDING_UUID --repository-url "$repository_url" \
  --output "$reports/selection.json"
```

### From existing CSV exports

This method needs no API credentials. Place uncompressed `assets.csv` and
`findings.csv` in `$reports` with machine headers (`use_readable_name=false`).
Filter the findings first. The helper includes every row and rejects a
selection that mixes assets.

- [Assets](https://developer.tenable.com/reference/inventory-asset-properties-list) need `asset_id,asset_class,asset_name`.
- [Findings](https://developer.tenable.com/reference/inventory-finding-properties-list) need `asset_id,finding_id,finding_name,finding_severity,state`.
  You can use `finding_detection_name` for the name. Include
  `finding_description` and `finding_solution` when available.

```sh
node examples/tenable-one/capture.mts --assets "$reports/assets.csv" \
  --findings "$reports/findings.csv" --asset-id "$asset_id" \
  --repository-url "$repository_url" --output "$reports/selection.json"
```

List additional chunks after `--findings`. To keep file locations, add
`--path-column file_path --line-column code_line_number` with your column names.
Use repository-relative paths. A zero line number leaves the line unspecified.
