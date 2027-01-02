# Import Tenable One code repository findings

Select a **Code Repository** in Tenable Exposure Management Inventory. Copy its asset UUID and the finding UUIDs you want. Verify the HTTPS clone URL independently in your source control system and, for local imports, use a checkout with a matching Git fetch remote. [Tenable asset details](https://docs.tenable.com/exposure-management/Content/inventory/asset-details.htm)

Import Tenable findings locally or publish them to a connected Cloud repository that supports Tenable.

## Export the selection

Run the [TypeScript download and capture helpers](../../examples/tenable-one/) from the source repository's root with Node.js 22.18 or later. They use built-in Node.js modules and require no package installation.

Use a directory outside both repositories that you own and only you can write to. The Node.js helpers use `/proc/self/fd` to keep the directory open and publish a new file with owner-only permissions. Choose a fresh output filename for each export.

For API downloads, set `TENABLE_ACCESS_KEY` and `TENABLE_SECRET_KEY` in the environment for a tenant with Inventory Export API access on `cloud.tenable.com`. The helper does not follow redirects. You can also [use existing CSV exports](#from-existing-csv-exports) without API credentials.

```sh
umask 077
reports=/private/path/tenable-export
mkdir -p "$reports"
asset_id=SELECTED_ASSET_UUID
repository_url=https://github.com/example/project
checkout=/path/to/project
node examples/tenable-one/download.mts --asset-id "$asset_id" \
  --finding-id SELECTED_FINDING_UUID --repository-url "$repository_url" \
  --output "$reports/selection.json"
```

Repeat `--finding-id` for additional findings. The helper requests separate asset and finding exports, polls for completion, downloads the CSV chunks, and checks each finding against the selected asset. [Export assets](https://developer.tenable.com/reference/inventory-export-assets) · [Export findings](https://developer.tenable.com/reference/inventory-export-findings) · [Export status](https://developer.tenable.com/reference/inventory-export-status) · [Download chunks](https://developer.tenable.com/reference/inventory-export-download)

### From existing CSV exports

Set `reports`, `asset_id`, `repository_url`, and `checkout` as shown above, but
skip `download.mts`. Put the existing CSV files in `reports` as `assets.csv` and
`findings.csv`, or adjust the paths in the capture command.
Select the findings in the CSV before running `capture.mts`. It includes every
finding row you supply and rejects the export if a row belongs to another asset.

Use uncompressed CSVs with machine headers (`use_readable_name=false`). The asset export needs `asset_id,asset_class,asset_name`. The findings export needs `asset_id,finding_id,finding_name,finding_severity,state` for the selected repository. The default title header `finding_detection_name` is also accepted. Include `finding_description` and `finding_solution` when available. [Asset properties](https://developer.tenable.com/reference/inventory-asset-properties-list) · [Finding properties](https://developer.tenable.com/reference/inventory-finding-properties-list)

```sh
node examples/tenable-one/capture.mts --assets "$reports/assets.csv" \
  --findings "$reports/findings.csv" --asset-id "$asset_id" \
  --repository-url "$repository_url" --output "$reports/selection.json"
```

Pass additional finding chunks after `--findings`. To retain file locations, add `--path-column file_path --line-column code_line_number`, substituting your tenant's column names. A path is repository-relative. A zero line number leaves the line unspecified.

## Preview, save and read back

Use the [installed CLI](../../README.md#quick-start) to preview the selection for the local checkout. Choose a stable tenant alias and keep it with the asset UUID in `--source-key` on repeat imports.

```sh
codex-security publish findings "$reports/selection.json" --provider tenable \
  --to local --repository "$checkout" --source-repository-url "$repository_url" \
  --source-key "TENANT_ALIAS/$asset_id" --dry-run --format json
```

Check the preview against your selection. The repository URL identifies the code
repository mapped to the Tenable asset. For a reported code location, check
`evidence.locations`. The vendor description is in `evidence.description`.
The original state and optional solution are in `evidence.source_data.finding`.

Remove `--dry-run` and confirm to save. Run
`codex-security findings imported "$checkout" --format json` to read back
the exact Tenable finding ID and its initial `not_assessed` Codex assessment.
Reusing the source key updates changed evidence and preserves the version of
an identical finding.

## Preview in Cloud

Use the same asset, verified clone URL and source key. Cloud checks that the
asset's repository matches the connected destination.

```sh
codex-security publish findings "$reports/selection.json" --provider tenable \
  --to cloud --repository "$repository_url" --source-repository-url "$repository_url" \
  --source-key "TENANT_ALIAS/$asset_id" --dry-run --format json
```

Check the destination, findings and exclusions. If the account supports this
import, [confirm and verify the upload](README.md#save-or-publish-and-verify).
