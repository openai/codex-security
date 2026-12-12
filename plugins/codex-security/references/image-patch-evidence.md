# Image dependency patch evidence

Identify the consuming build definition and target platform. In standard mode, generate a native Syft JSON SBOM for the baseline and rebuilt images with `syft IMAGE --scope squashed -o syft-json`. Establish that each SBOM came from the intended build.

From the plugin directory, run the helper with a trusted Grype executable on PATH and a local database. It scans the exact bytes of each inventory and includes their SHA-256 hashes in the evidence. In static mode use supplied evidence only and skip the scanner.

```sh
GRYPE_DB_AUTO_UPDATE=false python scripts/image_patch_evidence.py \
  --before-sbom before.syft.json --after-sbom after.syft.json \
  --advisory ADVISORY --package PACKAGE --package-type TYPE
```

The saved evidence identifies the Syft and Grype versions and the SHA-256 of each configuration. It records the database build date, schema version, provider names, and a SHA-256 over the checked `built`, `schemaVersion`, `from` and `providers` fields. These hashes use compact JSON with sorted keys and ASCII escaping. Configuration values and database origin URLs stay in the source reports.

The helper compares the `distro` and `arch` qualifiers in the selected package URLs. A reported fixed version applies across images only when each qualifier has the same value across the baseline matches and inventories, or when every record omits that qualifier. If a qualifier differs and the advisory disappears, the result is `inconclusive`. A remaining active match yields `still_reported`.

For RPM versions, an omitted epoch and an explicit zero epoch compare equally, including when intersecting fixes across scanner records. The report preserves the original version strings for common fixes. For the selected package, the helper follows advisory aliases through active and ignored matches in both images to identify any remaining active match. Grype's configured severity threshold can return exit status 2 with a completed report; the helper uses that report and continues to reject scanner execution failures.

Alongside the patch, show the build definition, manifest digests, platform, package versions, database date, selected match and total counts. Report `reported_fix_present` as scanner evidence. Record the behavioral regression check separately. Establish deployment only with independent rollout evidence.
