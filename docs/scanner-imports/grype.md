# Import Grype dependency findings locally

Scan the checkout from its root and save the native JSON in a private directory
outside the checkout. You can also use a saved image or SBOM report.

```sh
report_dir=$(mktemp -d)
report="$report_dir/grype.json"
grype dir:. -o json --file "$report"
```

For an offline example, use `report=examples/normalized-import/grype-report.json`
from this repository’s root. The [synthetic report](../../examples/normalized-import/grype-report.json)
contains one npm and one Python finding. To use a local build of the SDK,
substitute `node sdk/typescript/bin/codex-security.mjs` for `codex-security` below.

```sh
import_grype() {
  codex-security publish findings "$report" --provider grype --to local \
    --repository . --source-key example/project/main --format json "$@"
}
import_grype --dry-run
```

Check the packages, advisories and paths before saving. Grype records no Git
remote, so verify the selected checkout yourself and omit
`--source-repository-url`. Use a stable source key for the project and branch.
With the example in a fresh workbench, `import_grype --yes` creates two findings.
Run it again to see two unchanged. [Save and verify](README.md#save-or-publish-and-verify)

## How installations map to findings

Each finding groups one advisory and qualified package by ecosystem,
architecture and artifact locations, including archive members. A lockfile can
contain several installations. The package list shows each combination of
installed version and fixes once. The highest-severity match supplies the
summary and `source_data.match`, with the rest in
`source_data.additional_matches`. Reordering matches replays unchanged. Changing
an installed version, a fix or the severity updates the finding in place.

Directory scans show paths relative to the scan root, with nested members
pointing to the outer archive. A single recognized manifest or lockfile becomes
the package's `manifest_path`. Image paths stay in the native evidence. The
preview stores the full image metadata once under `report.source`.

`report.native_match_count` counts input matches. The preview counts each group
and each exclusion once. An exclusion names the original array entry, such as
`matches[2]` for the third match.
