# Import Veracode Static Analysis findings

Use Findings API pages for one application's policy flaws with
`scan_type=STATIC`. Check that the application maps to a single Git repository.
[Pipeline scans](https://docs.veracode.com/r/veracode_static_scan) use different
flaw IDs.

## Try it in Codex

> Preview the Veracode policy findings in `../reports/policy-findings.json`
> for `https://github.com/example/project`. Show me the application, flaw IDs,
> affected files, and skipped flaws. Stop before saving or publishing.

<a id="quick-start"></a>

## Preview in the terminal

From the repository root, preview one complete [export](#export-findings-api-pages)
as a page or array of pages, including HAL links and pagination fields.
Replace the path, Git URL, and source key. The URL must match a comparable
local remote when available or the selected Cloud repository. Reuse the key
for this region, application, and scan context.

```sh
codex-security publish findings ../reports/policy-findings.json \
  --to local --repository . \
  --provider veracode --source-repository-url https://github.com/example/project \
  --source-key veracode/region/application-guid/static \
  --dry-run --format json
```

Check `applicationUrl` and `row.issue_id` under `evidence.source_data`. Review
excluded flaws, then [save locally or publish to Cloud](README.md#save-or-publish-and-verify).

## Identity and evidence

- Find the flaw by `issue_id` in the application at `applicationUrl`. The ID is
  specific to the API origin, application, and context. Build numbers and
  source lines can change.
- Check `row.finding_details` against your source files. Module, file, and
  line refer to the analyzed artifact. Verify fixes separately, even for
  resolved flaws. Later exports keep omitted flaws in the workbench.
- Titles use the category name, then the CWE name or ID. The original row
  keeps severity (0–5), CWE, mitigation, and resolution. The
  [Findings API](https://api.swaggerhub.com/apis/Veracode/veracode-findings_api_specification/2.1)
  can return numeric CWEs, category names, or expanded objects. Numeric
  category filters require category IDs in the rows.
- For SDK replay, use provider `veracode` and keep `source_finding_id` and
  `evidence.source_data` to verify the application and repository.

## Export Findings API pages

Use the application context. Sandbox, SCA, DAST, policy summaries, converted
SARIF, and multi-repository backlogs are unsupported.

<details>
<summary>Export all pages with Bash, HTTPie, and jq</summary>

Install the Veracode HMAC plugin for HTTPie. Use credentials with read access
to the application and Results API. Export `VERACODE_APPLICATION_GUID` in your
shell. Save this script outside the checkout as `export-veracode.sh`, set
`api` to the application's regional API origin, and keep any filters the same
across pages.

```bash
set -eu
umask 077
out=$(mktemp -d)
: "${VERACODE_APPLICATION_GUID:?Set the intended application GUID}"
api=https://api.veracode.com
guid=$(jq -ner --arg guid "$VERACODE_APPLICATION_GUID" '$guid | ascii_downcase |
  select(test("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))')
application="$api/appsec/v1/applications/$guid"
page=0
while :; do
  http --ignore-stdin --check-status --body --timeout 20 --auth-type veracode_hmac GET \
    "$api/appsec/v2/applications/$guid/findings" \
    scan_type==STATIC page=="$page" size==100 > "$out/page.tmp" || exit "$?"
  pages=$(jq -er --arg app "$application" --argjson n "$page" '
    select(._links.application.href == $app and .page.number == $n) |
    .page.total_pages | numbers' "$out/page.tmp") || exit "$?"
  cat "$out/page.tmp" >> "$out/pages.stream" || exit "$?"
  page=$((page + 1))
  [ "$page" -lt "$pages" ] || break
done
jq -s '.' "$out/pages.stream" > "$out/report.tmp" &&
  mv "$out/report.tmp" "$out/policy-findings.json" &&
  printf '%s\n' "$out/policy-findings.json"
```

Use the path the script prints in the preview command.

```sh
bash "/private/path/export-veracode.sh"
```

Keep every page intact. The importer checks page counts, application, and
selection in the HAL links. If the backlog changes during export, retry.

[Veracode Findings API](https://docs.veracode.com/r/c_findings_v2_intro) · [Policy and Pipeline conversion examples](https://github.com/veracode/veracode-pipeline-scan-results-to-sarif)

</details>
