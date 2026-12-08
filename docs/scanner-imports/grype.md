# Import Grype dependency findings locally

Run these commands from the scanned checkout. Grype records no Git remote, so
verify the checkout and omit `--source-repository-url`. Use a stable source
key for the project and branch.

```sh
report="$(mktemp -d)/grype.json"
grype dir:. -o json --file "$report"
codex-security publish findings "$report" --provider grype --to local \
  --repository . --source-key example/project/main --format json --dry-run
```

Review the preview, then replace `--dry-run` with `--yes` to save. To try it
offline, use the [example report](../../examples/normalized-import/grype-report.json)
for `$report`. The first save creates two findings. Repeating it returns two
unchanged. [Verify the saved records](README.md#save-or-publish-and-verify)

Each finding groups installations by advisory, ecosystem, package,
architecture and location, including archive members. An upgrade updates the
finding in place. The highest-severity match supplies the summary and
`source_data.match`. The rest are in `source_data.additional_matches`.
The preview counts groups and exclusions. `report.native_match_count` counts
input rows. An exclusion names the original entry, e.g. `matches[2]`.

Directory scans link to files under the scan root. Nested members link to
the outer archive. A single recognized lockfile or manifest becomes
`manifest_path`. Image paths remain in the native evidence and full image
metadata stays under `report.source`.
