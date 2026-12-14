# Import Grype dependency findings locally

Run from the scanned checkout. Grype records no Git remote, so omit
`--source-repository-url` and use a stable key for the project and branch.

```sh
report="$(mktemp -d)/grype.json"
grype dir:. -o json --file "$report"
codex-security publish findings "$report" --provider grype --to local \
  --repository . --source-key example/project/main --format json --dry-run
```

Replace `--dry-run` with `--yes` to [save and verify](README.md#save-or-publish-and-verify).
The [offline example](../../examples/normalized-import/grype-report.json)
creates two findings. Repeating it leaves both unchanged.

Each finding groups matches by advisory, ecosystem, package, architecture and
location, including archive member. Upgrades update the same finding. The
highest severity supplies the summary. See `source_data.match` and
`additional_matches` for the records and `report.native_match_count` for the
input count. Exclusions name the original match index.

Directory locations point to files under the scan root, including outer
archives. A single recognized manifest or lockfile supplies `manifest_path`.
Image paths stay in native evidence and image metadata in `report.source`.
