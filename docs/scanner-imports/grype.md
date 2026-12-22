# Import Grype dependency findings locally

Use a saved Grype JSON report. The CLI detects a report with `descriptor.name`
set to `grype` and a `matches` array. For a fresh scan, run Grype outside the checkout
with a trusted configuration. Grype can load settings from its working directory.
Scan the root of the checkout you will select for import.

```sh
checkout=/path/to/checkout
report="$(mktemp -d)/grype.json"
grype --config /path/to/trusted/grype.yaml "dir:$checkout" -o json --file "$report"
codex-security publish findings "$report" --provider grype --to local \
  --repository "$checkout" --source-key example/project/main --format json --dry-run
```

Grype records no Git remote. Omit `--source-repository-url` and use a stable
key for the project and branch. For images, add the logical image name to
the key. Use `--source-key example/project/main/api` for the API report and
`--source-key example/project/main/worker` for the worker report. Sharing a key
can overwrite another image's findings. Keep versions and digests out of
the key so upgrades update existing findings.

Replace `--dry-run` with `--yes` to
[save and verify](README.md#save-or-publish-and-verify). The
[offline example](../../examples/normalized-import/grype-report.json)
creates two findings. Repeating it leaves both unchanged.

The importer counts only entries in `matches`. Suppressed findings in
`ignoredMatches` are neither imported nor counted as exclusions. Exclusion
positions start at 1 in the original `matches` array.

Each finding groups matches by advisory, ecosystem, package, architecture and
location, including archive member. A version in the package's own file
name, such as `lib/jackson-databind-2.9.7.jar`, or in its `.dist-info` or
`.egg-info` directory is left out when the name and version match the
package. Upgrades update the same finding, and side by side versions of one
installation share it. Other paths stay as reported. The highest severity
supplies the summary. See `source_data.match` and
`source_data.additional_matches` for the original records.

Directory locations point to files under the scan root, including outer
archives. A shared finding lists the locations of every version. A single
recognized manifest or lockfile supplies `manifest_path`. Ambiguous paths and
image paths stay in native evidence. The report retains the full source in
`report.source` and the scanner version in `report.grype_version`. Individual
image findings also retain the image ID when it fits the SHA-256 digest format's length.
