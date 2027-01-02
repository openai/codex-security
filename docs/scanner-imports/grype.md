# Import Grype dependency findings locally

The CLI detects Grype JSON by `descriptor.name` and the `matches` array.
For a fresh scan, target the checkout root. Run Grype outside the checkout
with a trusted configuration because it can load settings from its working directory.

```sh
checkout=/path/to/checkout
report="$(mktemp -d)/grype.json"
grype --config /path/to/trusted/grype.yaml "dir:$checkout" -o json --file "$report"
codex-security publish findings "$report" --provider grype --to local \
  --repository "$checkout" --source-key example/project/main --format json --dry-run
```

Grype records no Git remote. Omit `--source-repository-url`. Keep the source
key stable across upgrades and distinct for each project, branch and image
(e.g. `example/project/main/api`). Sharing a key can overwrite another image's findings.

Replace `--dry-run` with `--yes` to
[save and verify](README.md#save-or-publish-and-verify). The
[offline example](../../examples/normalized-import/grype-report.json)
creates two findings. Repeating it leaves both unchanged.

Counts and one-based exclusion positions refer to `matches`. The importer skips
suppressed entries in `ignoredMatches`.

Matches share a finding by advisory, ecosystem, package, architecture and
location, including archive members. On Windows, drive letters and UNC server
and share names are case-insensitive. Extended-length drive and UNC paths
identify the same files as their ordinary spellings. Directories, filenames
and member names keep their case below the scan root.
An absolute scan target determines the path syntax. With a relative target,
a drive or UNC path in an artifact's locations or Java metadata identifies
Windows syntax for that artifact only. Without that signal, the importer
treats backslashes as literal characters and omits those paths from checkout
locations. For file scans, the importer uses the declared target to identify
equivalent absolute and relative names when the artifact's paths agree.
If the report omits locations, a file target supplies the outer path. When
a Java virtual path has no clear owner, its full name distinguishes the
finding without adding a checkout location. A change in that name can
create a new finding.

The importer recognizes the package's own version in `name-version` filenames, `name.version` NuGet archives and
Python `.dist-info` or `.egg-info` directories. Other filename conventions
can create a separate finding on upgrade. The most severe match supplies
the summary. The originals are in `source_data.match`
and `source_data.additional_matches`. When replaying a native preview through
the SDK, keep its `report`. The importer verifies each occurrence ID and
rebuilds the grouped evidence from the retained matches.

Directory locations list files under the scan root for every version, including
outer archives. A single recognized manifest or lockfile supplies `manifest_path`.
Ambiguous and image paths stay in native evidence. See `report.source` and
`report.grype_version` for shared metadata. Image findings also retain image
IDs up to the length of a SHA-256 digest with its prefix.
