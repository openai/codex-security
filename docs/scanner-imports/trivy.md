# Import Trivy dependency findings

The Trivy reader accepts schema-v2 JSON from a repository or filesystem scan,
optionally compressed with gzip. It imports language-package vulnerabilities and
lists excluded sections, including OS packages, secrets, and misconfigurations.
You do not need to install Trivy to import a saved report.

## Preview the report

To create a report, run
`trivy fs --scanners vuln --format json --output /private/path/trivy.json .`
from the checkout root. Choose a private output directory outside the checkout.

Set `--trivy-scan-root` to the directory Trivy scanned, relative to the checkout.
Use `.` for the whole checkout or, for example, `apps/web` for a subtree.

```sh
codex-security publish findings /private/path/trivy.json --to local --repository /path/to/checkout \
  --provider trivy --trivy-scan-root . --source-key example/project/main --dry-run --format json
```

Check the repository, manifest paths, versions and exclusions in the preview. Keep the same source key across scans of the same project and branch. Cloud requires a deployment that accepts the `trivy` provider. [Save or publish and verify](README.md#save-or-publish-and-verify).

## Match the report to its checkout

A repository scan can omit `--trivy-scan-root` when its remote target and Git metadata corroborate a whole-checkout scan. A filesystem scan always needs the scan root. A filesystem artifact name is a display label. Trivy's Git metadata is the source of its repository claim. When the report or local checkout has no comparable remote, verify the source independently.

Use credential-free repository URLs. If the importer reports ambiguous or conflicting repository claims, compare `Metadata.RepoURL` with the checkout's Git remotes. Regenerate the report with a verified HTTPS URL or an unambiguous SSH remote, preserving its account, host, port and path. An artifact label cannot restore an SSH account that Trivy omitted. Unknown Git hosts may require the same remote spelling. If a Windows report uses backslashes as directory separators, regenerate it with Trivy v0.36.0 or later to get repository paths that use `/`.

## Check affected versions

`Read` counts input rows. `Ready` counts findings. The reader groups affected
versions when the analyzer, advisory, package name, target and package path
match. For example, suppose one advisory affects two versions of a package in
`package-lock.json` and one version in `apps/web/package-lock.json`. The preview
shows **3 read, 2 ready, 0 excluded**. Each lockfile gets its own finding.

In the JSON preview, check each `evidence.packages[]` entry's `installed_version`
against its own `fixed_versions`. The most severe match supplies the finding's
severity, title, description and primary advisory link (`evidence.url`). An
invalid primary link excludes only that input row. A missing link is allowed.

To find the declaration for a particular version, use `evidence.source_data`
for the primary match and `evidence.source_data.additional_matches[]` for the
other distinct matches. Each retains Trivy's `vulnerability`, including the
original `FixedVersion` expression and `References` when supplied, and the
matched `package` with its full `Locations` when available. Ambiguous archive
paths stay in this native evidence.

`evidence.locations` combines distinct locations across versions, so its indexes
do not correspond to `evidence.packages`. Cloud includes the first 100 locations
per finding. If the combined evidence still exceeds a
[Cloud limit](schema-guide.md#verify-local-and-cloud-imports), Cloud preparation
excludes every row for that finding. You can still save it locally.

## Repeat an import

When you repeat a local import with the same source key, changes to severity,
installed versions or declaration lines update the existing finding. In the
example above, if the next scan reports only one affected version in the root
lockfile, that version replaces the previous list. If the report omits the
nested lockfile entirely, its saved finding stays open.

Trivy can scan uncommitted files. Its reported commit stays in
`evidence.source_data.report.Metadata.Commit`. Imported findings start as
`not_assessed`, including when Trivy reports an upstream fix.

With the SDK, use `readTrivyFindings` for a file or `normalizeTrivyFindings` for
parsed JSON. When selecting rows from a repository-bound report, retain its
native header and each row’s `source_data.report` or `details.repository.url`,
and import with provider `trivy`. Keep the report metadata when saving a
normalized batch. Grouped imports use `report.trivySourceIds` to identify the
original rows in exclusions. Empty and fully excluded reports also retain
their native header.

If a private-inbox upload is interrupted and the connected repository is renamed, check the existing job before retrying. The new catalog URL can fail the original report’s source check.

When changing CLI versions with a Cloud upload pending, finish the upload with the version that created it. A change to finding IDs or evidence can prevent another version from recognizing the request.
