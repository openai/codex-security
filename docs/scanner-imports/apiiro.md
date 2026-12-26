# Import Apiiro risks locally

Export one repository's SAST, open source (OSS) or secrets risks from Apiiro and
import them into the local workbench with `--provider apiiro --to local`. This
reader does not support Cloud publication.

It reads saved responses of the Apiiro risk endpoints
`/rest-api/v2/risks/sast`, `/rest-api/v2/risks/oss` and
`/rest-api/v3/risks/secrets`. A file can hold one response page, an array of
pages, or an array of risks. All risks in a file must belong to one repository.

## Export and preview

Create an Apiiro API token and find the repository key with the List
repositories API, as described in the
[Apiiro API reference](https://docs.apiiro.com/api). Apiiro keeps one key per
monitored branch. Set `APIIRO_BASE_URL` to the HTTPS origin of your Apiiro
environment, `APIIRO_API_TOKEN` to the token and `APIIRO_REPOSITORY_ID` to the
repository key. The origin is `https://HOST` or `https://HOST:PORT`: a value
with a user name, a path, a query or a fragment is rejected before any request
is sent.

The [export helper](../../examples/apiiro/export.py) is part of the Codex
Security source repository. It requests one category for one repository with
`filters[RepositoryID]` and 1,000 risks per page, follows each `next` token and
writes every page as it arrives to a temporary file beside the output, which
gets its final name only when the export is complete. It retries a page that is
throttled, fails with a server error or times out. If Apiiro returns a `next`
token that it already returned, the helper stops with an error and removes the
temporary file. Run it from that repository's root and save the
export in a private directory outside the source checkout:

```sh
report_dir=$(mktemp -d "${TMPDIR:-/tmp}/apiiro.XXXXXX")
python3 examples/apiiro/export.py --category sast \
  --repository-id "$APIIRO_REPOSITORY_ID" --output "$report_dir/apiiro-sast.json"
```

Use `--category oss` or `--category secrets` for the other risk types, each in
its own file. Set `TARGET_CHECKOUT` to the local checkout of the exported
repository, not the Codex Security source checkout, and `SOURCE_REPOSITORY_URL`
to that repository's HTTP(S) clone URL. The URL must match the repository URL in
the export and a configured Git fetch remote of the checkout.

```sh
codex-security publish findings "$report_dir/apiiro-sast.json" \
  --provider apiiro --to local --repository "$TARGET_CHECKOUT" \
  --source-repository-url "$SOURCE_REPOSITORY_URL" \
  --source-key "apiiro/$APIIRO_REPOSITORY_ID" --dry-run --format json
```

Review the repository, source key, findings and exclusions. Replace `--dry-run`
with `--yes` to save: without `--yes` the CLI asks for confirmation, and exits
with status 2 when it cannot ask, such as in a script. Then run
`codex-security findings imported "$TARGET_CHECKOUT" --format json` to read
back the stored evidence. No Apiiro credentials are needed to import a saved
file. See the [synthetic export](../../examples/apiiro/findings.json) for an
example of the accepted JSON.

## Identity and evidence

Each record uses the Apiiro risk `id` within the source key. The source key
must be the exported repository key or end with `/` and that key, such as
`apiiro/$APIIRO_REPOSITORY_ID`, so two monitored branches never share one saved
source. Reuse the same source key for later exports of that repository, and for
its SAST, OSS and secrets files. A repeat import updates matching evidence; omitted risks remain
stored. Duplicate risk IDs are excluded rather than choosing one row.

| Apiiro risk | Finding kind | Mapped fields                                                                                                                                   |
| ----------- | ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| SAST        | `sast`       | `issueTitle` as the title, description, remediation, bare `CWE-n` weakness IDs and the AI triage result as the scanner verdict                  |
| OSS         | `advisory`   | Package name and version split from `dependencyName`, CVE and GHSA advisory IDs, CWE weakness IDs, nearest fixed versions and the manifest path |
| Secrets     | `secret`     | Secret type, validity and the commit as the code revision. The retained risk record keeps only a fixed list of fields, described below          |

Every finding also keeps the risk level, repository URL and branch, file path
and line, Apiiro risk link, risk status and policy name. The scanners that
reported the risk are stored as the scanner origin, so findings that Apiiro
ingested from another scanner stay labelled with that scanner. The Apiiro risk
is retained under `evidence.source_data.risk`. A SAST risk without an issue
title uses its finding name, then its policy name.

For a secrets risk, the retained record keeps only a fixed list of fields, at
every depth: identifiers, links, names, statuses, levels, dates, the secret
type and validity, the branch, commit, file path and line, and the repository,
application and team it belongs to. Every other field is dropped, including
fields that Apiiro adds later. So the secret previews, the censored lines and
the secret digest are never stored or printed, and neither are comments,
override messages, tags or contributors. The `Secrets` category identifies
these risks even when an export omits the secret type. A risk with preview or
digest fields but no secret category or type is excluded. Other SAST and OSS
risks are retained whole. On SDK replay the importer rebuilds the evidence
from the retained risk and rejects discrepancies.

Apiiro status and triage do not set a Codex verdict: new local assessments
start as `not_assessed`.

## Severity

| Apiiro risk level | Codex Security severity |
| ----------------- | ----------------------- |
| Critical          | `critical`              |
| High              | `high`                  |
| Medium            | `medium`                |
| Low               | `low`                   |
| Informational     | `informational`         |
| Any other value   | `unknown`               |

## Skipped and excluded risks

The reader leaves these risks out of the import. They are not counted as `Read`
or `Excluded` and do not change the exit status. The terminal summary counts
them by reason on a `Left out:` line, also when no finding remains. The
`--format json` output counts them under `report.skipped` as `license_risks`,
`malicious_packages` and `without_vulnerabilities`:

- OSS license risks.
- OSS risks without a vulnerability, such as malicious-package and
  package-health risks. Malicious-package risks, which carry a malware list, are
  counted as `malicious_packages`.

An export that holds only such risks, for example only malicious packages, is
not an error: the import reads 0 findings, prints the `Left out:` line, stores
nothing and exits with status 0.

SAST risks that Apiiro AI triage marked `FalsePositive` are imported like the
other SAST risks, with `FalsePositive` as their scanner verdict under
`evidence.details.scanner_verdict`. The local findings list has no filter by
scanner verdict, so these findings appear with the others. A repeat import
updates the verdict of a saved risk when Apiiro changes it.

The preview lists these risks as `Excluded`, each with its reason. A saved
import stores the remaining findings and exits with status 1 when the report has
exclusions:

- Risks without a repository URL or a repository key.
- Risks that are not SAST, OSS or secrets risks.
- OSS risks whose `vulnerabilities` value is not a list.
- Risks whose Apiiro link is not a valid URL. A risk without a link is imported.
- Risks with a duplicate ID.

## Incomplete exports

A page names the page that follows it in `next`. When the last page in the file
names a next page, the file is not the whole export: the terminal summary
prints a warning and the `--format json` output sets `report.lastPageHasNext`
to `true`. The risks in the file are still imported, so a part of an export, or
one file of a split export, can be imported on purpose. The warning does not
change the exit status, so check for it when the file should be a whole export.

## Known limitations

- Local import only. Cloud publication is not supported.
- SAST, OSS and secrets risks only. Infrastructure-as-code and other risk
  categories are not imported.
- AI-triaged false positives are imported with their verdict; there is no
  option to leave them out or to filter the local findings by scanner verdict.
- OSS and secrets risks have no AI triage result.
- One monitored repository per file. Apiiro keeps one repository key per
  monitored branch, so a file with risks from another repository or another
  repository key is rejected.
- The export helper selects risks by category and repository only and has no
  other filters. To export a subset, for example by risk level, do not use the
  helper: call the Apiiro REST API yourself. Request the risks endpoint of the
  category with `filters[RepositoryID]` and more `filters[...]` parameters,
  such as `filters[RiskLevel]`, follow each `next` token and save the pages as
  a JSON array. The Apiiro API reference lists the filters of each endpoint.
- A file is read into memory as a whole, so keep one file under about 200 MB.
  In a test with synthetic SAST risks of about 8 KB each, a 200 MB file of
  25,000 risks was saved in 15 seconds with a peak of 4 GB of memory, also with
  `--format json`. A 260 MB file of 33,000 risks was still saved, in 21 seconds
  with a peak of 5 GB, and a 270 MB file of 34,000 risks failed with
  `Invalid string length`. A save with `--format json` prints every finding, so
  it fails earlier: it failed at 250 MB and 32,000 risks. The limit is the
  largest string that Node.js can hold, so larger risks reach it with fewer
  rows. For a larger export, split the array of pages into several files and
  import each one with the same source key: a repeat import adds and updates
  findings and removes none.
- Locations have a file path and a start line only: no end line or columns.
  Apiiro reports no line for most OSS risks and for some secrets risks.
- OSS findings have no package ecosystem. One finding covers every
  vulnerability of a dependency.
- The export has no last-updated time, so findings carry no source update time.
