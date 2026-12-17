# Import ArmorCode findings

Use an ArmorCode Findings API JSON report for **one repository**. You can
save findings locally. Cloud publication is unverified.

## Try it in Codex

> Preview `../reports/armorcode.json` for this project. Show me the repository,
> which ArmorCode findings match, and any skipped rows. Stop before saving or
> publishing.

## Preview in the terminal

From the project root, set the path to your [export](#export-from-armorcode).
Replace `ORG_ID/APP_ID` with a key you can reuse for the same organization and
selection.

```sh
report=../reports/armorcode.json
codex-security publish findings "$report" --to local --repository . \
  --provider armorcode --source-key ORG_ID/APP_ID --dry-run --format json
```

If a SAST finding lacks a repository URL, verify it in ArmorCode and add
`--source-repository-url URL`. All repository fields must agree and match the
project's Git remotes. Check the preview for duplicate IDs and skipped rows,
then [save locally and verify](README.md#save-or-publish-and-verify).

## Export from ArmorCode

Choose SAST findings for one repository. Filtering only by severity or status
can mix projects. Set `HOST_URL` to your ArmorCode host, `ARMORCODE_API_KEY` to
your API key, and `ARMORCODE_QUERY` to the JSON request file for that selection.
Save the response privately outside the project.

```sh
report_dir=$(mktemp -d "${TMPDIR:-/tmp}/armorcode.XXXXXX") &&
  curl --fail-with-body -X POST "https://$HOST_URL/api/findings" \
    -H 'accept: application/json' \
    -H "authorization: Bearer $ARMORCODE_API_KEY" \
    -H 'content-type: application/json' \
    --data-binary "@$ARMORCODE_QUERY" > "$report_dir/armorcode.json" &&
  printf '%s\n' "$report_dir/armorcode.json"
```

Use the printed path for `report` in the preview.

<details>
<summary>Report fields and skipped findings</summary>

Use the API's `data.findings` or an exported `findings` array. Each row needs
a unique string or safe integer ID (`source_finding_id`, `findingId`, `id`, or
`finding_id`) and a title (`title`, `name`, or `findingName`). Duplicate IDs
exclude all matching rows. For other field names, [map the export with the SDK](../../sdk/typescript/docs/sdk.md#import-external-findings).

The primary link is `url`, or `findingUrl` if `url` is missing or null. A
malformed primary link excludes the row. A blank `url` allows a valid
`findingUrl` or no link.

The importer uses the first usable paths from `locations`, `location`, or
`filePath` and normalizes Windows separators. Absolute paths and URLs stay in
the original record. The `cve` field accepts one ID or a list. Blank and
duplicate IDs are omitted. If locations or IDs exceed Cloud limits, the
importer keeps the original record when it fits.

Codex Security keeps the full row, including locations, CVEs and timestamps.
If the `scanType` array contains `SAST` (any case), it also extracts scanner
status, origin, verdict, rule and CWE IDs, and mitigation. [Repeat imports](schema-guide.md)
update matching findings and keep omitted ones.

</details>
