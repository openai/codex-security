# Import Grype dependency findings locally

Import a saved `grype -o json` report into the local workbench offline.
The reader groups affected versions of the same package and advisory at the
same artifact coordinates into one dependency finding.

## Create the report

Run Grype from the checkout root and write the report to a private directory
outside the checkout.

```sh
grype dir:. -o json --file /private/path/grype.json
```

Grype also scans an SBOM (`grype sbom:bom.json`) or a container image. The reader projects checkout-relative paths only from a directory source. Confirm that Grype scanned the selected checkout root. Image locations and paths from an SBOM without a directory source stay in the original evidence.

## Preview the report

```sh
codex-security publish findings /private/path/grype.json --to local \
  --repository /path/to/checkout --provider grype \
  --source-key example/project/main --dry-run --format json
```

Check the packages, advisories and manifest paths in the preview. The checkout
does not need to be a Git repository. Grype records no source-control URL, so do
not pass `--source-repository-url`; the findings bind to the selected checkout.
Keep the same source key across scans of the same project and branch. Remove
`--dry-run` and confirm to save. [Save and verify](README.md#save-or-publish-and-verify).

## Read the evidence

The [offline example](../../examples/normalized-import/README.md) imports and
replays a [synthetic report](../../examples/normalized-import/grype-report.json)
with npm and Python matches.

- `advisory_ids` starts with the match `id` and adds each `relatedVulnerabilities` id. `evidence.url` uses the first HTTP(S) link from `dataSource` or `urls`.
- Each entry in `packages` carries the qualified package name from a recognized PURL or Maven POM, falling back to the native artifact name. It includes the package ecosystem, the installed version, the `fix.versions` as fixed versions, and the manifest or lockfile path when exactly one reported checkout location has a recognized manifest filename.
- `locations` lists each checkout-relative artifact location. For directory scans, Grype can report an `accessPath` such as `/app/package-lock.json` rooted at the scanned directory. The reader imports it as `app/package-lock.json`. For a nested archive member the checkout location points to its outer archive. The reader recognizes member paths in `fullPath`, `accessPath` and older Java `metadata.virtualPath` fields. Grype reports no line numbers. All image paths stay in `source_data` only.
- Grype ranks Negligible below Low. A Negligible match imports as `informational`; an Unknown or missing severity imports as `unknown`.
- `evidence.source_data` keeps the native match, Grype version and scan source. Image configs, manifests and layer lists appear only once in the preview under `report.source`. Stored findings retain the image identifiers. Review the preview before sharing it.

## Repeat an import

The reader identifies a match by ecosystem, advisory, package name, architecture when available (`artifact.architecture` or the PURL’s `arch`), and the sorted set of artifact coordinates, including nested archive members. Directory paths use the normalized checkout location when available. A new severity, installed version or fix updates the same occurrence. A
different advisory, package, architecture or set of paths is a separate finding. When several matches have the same
identity and distinct known versions, one finding lists all affected versions
and their fixes. The most severe match supplies the summary and
`source_data.match`. Other native matches appear in `source_data.additional_matches`.
The preview counts these groups as records. `report.native_match_count` counts
the input matches. Each exclusion gives the one-based record position and names
the original JSON entries in its reason, such as `matches[2]` for the third
match. When matches share an identity and any version is repeated or
missing, each match is counted separately and excluded as ambiguous. Keep the same source key for one project and branch.
