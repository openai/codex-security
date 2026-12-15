# Import Tenzai Test findings locally

Use JSON from one existing Tenzai Test. A Test can cover several repositories.
Verify each finding in Tenzai and select only those for your project. Tenzai
supports local imports only.

## Try it in Codex

> Preview the Tenzai report at `../reports/tenzai-findings.json` for
> `https://github.com/example/project`. Check the Git remote and show me the
> Test ID, finding IDs and skipped rows. Stop before saving.

<a id="export-and-preview"></a>
<a id="preview-and-save"></a>

## Preview in the terminal

A [saved report](../../examples/tenzai/findings.json) needs no Tenzai login.
If you need a report, [collect it with Codex Security](#collect-a-test-with-codex-security)
or [export it with the Tenzai CLI](#export-with-the-tenzai-cli). Both options
read the existing Test without starting a new one.

Set `TENZAI_APP_ID` and `TENZAI_TEST_ID` to the application and Test UUIDs.
Set `SOURCE_REPOSITORY_URL` to the verified HTTP(S) clone URL matching a Git
fetch remote. From the project root, replace the example path with your file.

```sh
codex-security publish findings ../reports/tenzai-findings.json \
  --provider tenzai --to local --repository . \
  --source-repository-url "${SOURCE_REPOSITORY_URL:?}" \
  --source-key "${TENZAI_APP_ID:?}/${TENZAI_TEST_ID:?}" --dry-run --format json
```

Check the repository, source key, findings and exclusions, then
[save locally and verify](README.md#save-or-publish-and-verify).
Run `codex-security findings imported . --format json` to inspect the evidence.

## Collect a Test with Codex Security

Export `TENZAI_SERVICE_ACCOUNT_TOKEN` with read access to the application.
For multiple organizations, export `TENZAI_ORG_ID` with the organization UUID.
Only override `https://api.tenzai.io` by setting `TENZAI_API_URL` to another
trusted HTTPS origin.

Save the complete report in a private directory outside the project.

```sh
report_dir=$(mktemp -d "${TMPDIR:-/tmp}/tenzai.XXXXXX") &&
  codex-security import tenzai "${TENZAI_TEST_ID:?}" --format json \
    > "$report_dir/tenzai-findings.json" &&
  printf '%s\n' "$report_dir/tenzai-findings.json"
```

Collection also accepts a 22-character console ID. Keep the native Test UUID
in the source key. The collector checks the Test and application, complete
pagination, unique finding UUIDs and numeric precision. To select findings
by UUID or display ID, use the [SDK](../../sdk/typescript/docs/sdk.md#import-external-findings)
with `collectTenzaiFindings({ testId, token, findingIds })`.

## Export with the Tenzai CLI

Sign in with `tenzai auth login`. Export every page privately outside the project.

```sh
report_dir=$(mktemp -d "${TMPDIR:-/tmp}/tenzai.XXXXXX") &&
  tenzai --output json --no-ui-links finding list \
    --app-id "${TENZAI_APP_ID:?}" --test-id "${TENZAI_TEST_ID:?}" --paginate \
    > "$report_dir/tenzai-findings.json" &&
  printf '%s\n' "$report_dir/tenzai-findings.json"
```

For either export, [preview the printed file](#preview-in-the-terminal) if
all findings belong to this project. Otherwise, save the selected findings as a
separate JSON array and preview that file.

## Identity and evidence

You can also use a complete single-page `items` response or a native
`tenzai finding get` result with `testId`. Incomplete pages, application
summaries, PDF and DOCX reports are unsupported.

- Reuse the same application and Test key to update matching findings. Omitted
  findings stay saved. Mixed Tests or conflicting application IDs stop the import.
- The importer uses lowercase UUIDs. It skips missing or malformed IDs and all
  copies of duplicate IDs, even when their case differs. The optional `ui_link`
  must be valid or the importer skips that finding.
- `evidence.source_data.finding` keeps the original IDs, display IDs like
  `FIND-1`, runtime evidence and code references. Paths refer to Tenzai's source
  bundle and may have numbered prefixes. Verify them against your project.

<details>
<summary>Evidence fields and SDK imports</summary>

The import maps the finding name, severity, description, impact, suggested
code fixes, CVE and Test ID. Informational severity stays informational.
Missing or unrecognized values become `unknown`. Runtime findings carry no
SAST label or assumed checkout revision. New assessments start as `not_assessed`.

The built-in provider reserves `tenzai`. Rename any custom parser's provider
and use a different source key for native reports to avoid updating old
records. Existing keys keep their spelling.

Native and normalized imports reuse a matching stored UUID regardless of
case. Multiple stored matches stop the import without writing. Replaying an
old normalized preview can create a record with the original UUID spelling.
The SDK rejects duplicate UUIDs in one preview regardless of case.

Keep `tenzai` when replaying native evidence through the SDK. If supplied,
`evidence.source_scan_id` must match the finding's `testId`.

</details>
