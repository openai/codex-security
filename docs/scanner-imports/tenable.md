# Import Tenable One code repository findings

Select a **Code Repository** in Tenable Exposure Management Inventory. Copy its asset UUID and the finding UUIDs you want. Verify the HTTPS clone URL independently in your source control system and use it as the source URL for either destination. A local import requires a checkout with a matching Git fetch remote. [Tenable asset details](https://docs.tenable.com/exposure-management/Content/inventory/asset-details.htm)

## Export the selection

The [download and CSV capture helpers](../../examples/tenable-one/) are part of the Codex Security source repository. Run the Python commands from that repository's root. Set `TENABLE_ACCESS_KEY` and `TENABLE_SECRET_KEY` for a tenant with Inventory Export API access on `cloud.tenable.com`, or [use existing CSV exports](#from-existing-csv-exports). Keep the reports outside both the source repository and the checkout whose findings you are importing.

```sh
umask 077
reports=/private/path/tenable-export
mkdir -p "$reports"
asset_id=SELECTED_ASSET_UUID
repository_url=https://github.com/example/project
checkout=/path/to/project
python3 examples/tenable-one/download.py --asset-id "$asset_id" \
  --finding-id SELECTED_FINDING_UUID --repository-url "$repository_url" \
  --output "$reports/selection.json"
```

Repeat `--finding-id` for additional findings. The helper requests separate asset and finding exports, polls for completion, downloads the CSV chunks, and checks each finding against the selected asset. [Export assets](https://developer.tenable.com/reference/inventory-export-assets) · [Export findings](https://developer.tenable.com/reference/inventory-export-findings) · [Export status](https://developer.tenable.com/reference/inventory-export-status) · [Download chunks](https://developer.tenable.com/reference/inventory-export-download)

### From existing CSV exports

Set `reports`, `asset_id`, `repository_url`, and `checkout` as above, but skip `download.py`. Place the existing CSVs at the paths used below.

Use uncompressed CSVs with machine headers (`use_readable_name=false`). The asset export needs `asset_id,asset_class,asset_name`. The findings export needs `asset_id,finding_id,finding_name,finding_severity,state` for the selected repository. The default title header `finding_detection_name` is also accepted. Include `finding_description` and `finding_solution` when available. [Asset properties](https://developer.tenable.com/reference/inventory-asset-properties-list) · [Finding properties](https://developer.tenable.com/reference/inventory-finding-properties-list)

```sh
python3 examples/tenable-one/capture.py --assets "$reports/assets.csv" \
  --findings "$reports/findings.csv" --asset-id "$asset_id" \
  --repository-url "$repository_url" --output "$reports/selection.json"
```

Pass additional finding chunks after `--findings`. To retain file locations, add `--path-column file_path --line-column code_line_number`, substituting your tenant's column names. A path is repository-relative. A zero line number leaves the line unspecified.

## Preview and save locally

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

## Preview and publish to Cloud

Use the same selection file, verified source URL, and tenant/asset source key. For `--repository`, use the connected Cloud repository URL or ID instead of a checkout path. Preview the destination before sending the findings:

```sh
codex-security publish findings "$reports/selection.json" --provider tenable \
  --to cloud --repository "$repository_url" --source-repository-url "$repository_url" \
  --source-key "TENANT_ALIAS/$asset_id" --dry-run --format json
```

Check the account, repository, finding IDs and exclusions. Cloud support depends on the destination: a workspace that advertises Tenable private imports shows `privateImport` in the preview; `requests` identifies a repository publisher. If the destination does not support Tenable, you can still save the selection locally.

To publish, remove `--dry-run` and confirm the reviewed selection. For a private inbox, check the completed job and its processed and error counts. For the repository publisher, check the verified findings, unacknowledged findings and failures in the receipt. [How to verify the import](README.md#verify-the-import)
