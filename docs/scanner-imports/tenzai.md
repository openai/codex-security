# Import Tenzai Test findings

Collect an existing Test with Codex Security or the Tenzai CLI. Both workflows
are read-only. Use a private directory outside the checkout and set
`TENZAI_APP_ID` and `TENZAI_TEST_ID` to the application and Test UUIDs.

```sh
report_dir=$(mktemp -d "${TMPDIR:-/tmp}/tenzai.XXXXXX")
```

## Collect a Test with Codex Security

Use a token with read access to the application. Set `TENZAI_ORG_ID` to
the organization UUID for multi-organization tenants. Set `TENZAI_API_URL`
only for a trusted HTTPS origin other than `https://api.tenzai.io`.

```sh
TENZAI_SERVICE_ACCOUNT_TOKEN="$read_token" codex-security import tenzai "$TENZAI_TEST_ID" \
  --format json > "$report_dir/tenzai-findings.json"
```

Collection also accepts a 22-character console ID. Keep the native UUID
for the import key. The collector checks Test and application identity,
page completeness, unique finding UUIDs and numeric precision. To select
findings by UUID or display ID, use the SDK's
`collectTenzaiFindings({ testId, token, findingIds })`.

## Export with the Tenzai CLI

Sign in with `tenzai auth login` and export every page.

```sh
tenzai --output json --no-ui-links finding list \
  --app-id "$TENZAI_APP_ID" --test-id "$TENZAI_TEST_ID" --paginate \
  > "$report_dir/tenzai-findings.json"
```

## Preview and save

The reader accepts either JSON array, a complete single-page `items`
response or one native `tenzai finding get` result with a Test ID. It rejects
incomplete pages, application-level summaries, PDF and DOCX reports.

Verify in Tenzai that every selected finding belongs to this source repository.
A Test can cover multiple sources. Select only the findings for the checkout
you intend to assess. Set `SOURCE_REPOSITORY_URL` to its verified HTTP(S) clone
URL. For a local import, it must match a Git fetch remote of the checkout.
The native export does not independently identify that repository.

```sh
codex-security publish findings "$report_dir/tenzai-findings.json" \
  --provider tenzai --to local --repository . \
  --source-repository-url "$SOURCE_REPOSITORY_URL" \
  --source-key "${TENZAI_APP_ID:?}/${TENZAI_TEST_ID:?}" --dry-run --format json
```

Review the repository, source key, findings and exclusions. Replace `--dry-run`
with `--yes` to save. Read back the stored evidence with
`codex-security findings imported . --format json`. No Tenzai credentials are
needed to import a saved file. See the
[synthetic export](../../examples/tenzai/findings.json) for an example.

## Preview in Cloud

Use the same source key and verified repository URL. The Cloud destination
must refer to that repository. Review the native evidence, including runtime
details and reproduction steps, before uploading it.

```sh
codex-security publish findings "$report_dir/tenzai-findings.json" \
  --provider tenzai --to cloud --repository "$SOURCE_REPOSITORY_URL" \
  --source-repository-url "$SOURCE_REPOSITORY_URL" \
  --source-key "$TENZAI_APP_ID/$TENZAI_TEST_ID" --dry-run --format json
```

Check the destination, findings and exclusions. If the account supports this
import, [confirm and verify the upload](README.md#save-or-publish-and-verify).

## Identity and evidence

New native imports use the lowercase form of the finding `id` UUID within the
source key. The original spelling stays in the evidence. Missing or malformed
UUIDs are excluded. If a UUID appears more than once, including with different
letter cases, the reader excludes every occurrence. Display IDs such as
`FIND-1` remain in the evidence. A malformed `ui_link` excludes that finding.
The link is optional.

Reuse the same application/Test source key for later exports of that Test.
A repeat import updates matching evidence. Omitted findings remain stored.
The reader rejects reports with multiple Tests or conflicting application IDs.

If you previously used `tenzai` for a custom SDK parser, choose a distinct
provider name for that parser before importing again. The built-in reader
reserves `tenzai` for native reports. Avoid reusing an old custom source key
for a native report because a matching ID updates the existing record.
Previously stored custom records and uppercase IDs are not renamed automatically.

Replaying an earlier normalized preview can create a record with its original
UUID spelling. Both native and normalized imports reuse a matching stored key
regardless of case. If multiple stored keys match the same UUID in this source,
the import stops without writing. The SDK also rejects duplicate UUIDs in one
preview even when they differ only by case.

The reader maps `name`, reported severity, description, impact, code-fix
remediation, CVE and Test ID. Informational findings stay informational; missing
or unrecognized severity stays unknown. The complete native record is retained
under `evidence.source_data.finding`, including status, CWE, CVSS, endpoints,
reproduction steps, verified claims, evidence and code references.

Code references use Tenzai's source-bundle paths, which can include numbered
source prefixes. They remain in the native evidence; the reader does not strip
prefixes or claim checkout-relative locations or a single code revision.
It also does not label runtime findings as SAST. Tenzai status and evidence do
not set a Codex verdict: new local assessments start as `not_assessed`.

When replaying normalized evidence through the SDK, keep the `tenzai` provider.
If set, `evidence.source_scan_id` must match the native finding’s `testId`.
