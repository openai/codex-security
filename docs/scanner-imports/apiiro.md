# Import Apiiro risks locally

Use `--provider apiiro --to local` to import SAST, open source (OSS) or secrets
risks for one monitored repository. The reader accepts one response page, an
array of pages, or an array of risks. It does not support Cloud publication.

## Export and preview

Create a token and look up the monitored repository key with the List
repositories API in the [Apiiro API reference](https://docs.apiiro.com/api).
Set `APIIRO_BASE_URL` to your Apiiro HTTPS origin, `APIIRO_API_TOKEN` to the
token and `APIIRO_REPOSITORY_ID` to the key.

Run the [export helper](../../examples/apiiro/export.py) from the Codex
Security source checkout. **The raw export can contain sensitive data**,
including secret previews and digests. Use a private directory outside your
checkouts and remove the export when you no longer need it.

```sh
report_dir=$(mktemp -d "${TMPDIR:-/tmp}/apiiro.XXXXXX")
python3 examples/apiiro/export.py --category sast \
  --repository-id "$APIIRO_REPOSITORY_ID" --output "$report_dir/apiiro-sast.json"
```

Use `--category oss` or `--category secrets` for the other endpoints. The
helper reads `/rest-api/v2/risks/sast`, `/rest-api/v2/risks/oss` or
`/rest-api/v3/risks/secrets` with `filters[RepositoryID]`. It follows page
cursors, retries throttling, server errors and timeouts, and refuses redirects.
It creates the output only when the export is complete and never overwrites
an existing file. For other filters, save the API response pages yourself.

Set `TARGET_CHECKOUT` to the local checkout of the exported repository and
`SOURCE_REPOSITORY_URL` to its HTTP(S) clone URL. The URL must match the
export and a Git fetch remote. The importer needs no Apiiro credentials.

```sh
codex-security publish findings "$report_dir/apiiro-sast.json" \
  --provider apiiro --to local --repository "$TARGET_CHECKOUT" \
  --source-repository-url "$SOURCE_REPOSITORY_URL" \
  --source-key "apiiro/$APIIRO_REPOSITORY_ID" --dry-run --format json
```

Check the repository, source key, findings, exclusions and report. Replace
`--dry-run` with `--yes` to save. Without `--yes` the CLI asks for confirmation
and exits with status 2 if it cannot prompt. Read the saved evidence with
`codex-security findings imported "$TARGET_CHECKOUT" --format json`.
See the [synthetic export](../../examples/apiiro/findings.json).

## Identity and evidence

Apiiro assigns a repository key per monitored branch. The source key must equal
that key or end with `/` followed by the key. Reuse the same source key across
categories and later exports. Each risk ID identifies one finding within the
source. Repeat imports update matching findings and leave omitted ones in place.

| Category | Finding kind | Evidence                                                                                                                                                                     |
| -------- | ------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SAST     | `sast`       | Issue title, description, remediation, CWE IDs and scanner verdict. A missing title falls back to the finding or policy name.                                                |
| OSS      | `advisory`   | Dependency name and version, manifest path, advisory IDs, CWE IDs and nearest fixed versions. One finding covers the dependency’s vulnerabilities. No ecosystem is inferred. |
| Secrets  | `secret`     | Secret type, validity and commit. Only listed metadata fields are retained, even when the secret type is missing.                                                            |

Findings also carry the source status, policy, scanner names, repository, branch
and available file and line. Critical, high, medium, low and informational risk
levels map to the corresponding severity. Other levels are unknown.

SAST risks marked `FalsePositive` remain visible with that scanner verdict.
The local list cannot filter by scanner verdict. New Codex assessments start
as `not_assessed`.

The native risk is stored under `evidence.source_data.risk`. For secrets, the
reader drops previews, digests, free text and unlisted fields throughout the
record. SAST and OSS retain additional vendor data. Review it before saving.
An imported preview must match the evidence derived from its retained risk,
including the repository key, branch and scanner verdict.

## Check completeness

- `report.skipped` counts `license_risks`, `malicious_packages` and
  `without_vulnerabilities`. These OSS risks appear under `Left out` and do
  not count toward `Read` or `Excluded`. A file containing only skipped risks
  saves nothing and exits successfully.
- `report.lastPageHasNext` is true if the last page has a continuation cursor.
  The CLI warns and still imports the available pages. A false value cannot
  establish that all earlier pages were supplied.
- Unsupported categories, duplicate IDs, missing repository metadata, invalid
  risk links and malformed vulnerability lists cause exclusions. A missing
  link is allowed. Saving with exclusions stores the remaining findings and
  exits with status 1. Mixed repositories or repository keys reject the file.

The reader holds the export in memory. JSON output can also exceed Node.js
string limits. For large exports, split the page array into smaller files and
import each with the same source key. Check skips and pagination even when the
command exits successfully.
