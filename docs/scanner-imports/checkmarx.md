# Import Checkmarx SAST findings

Use `--provider checkmarx` for a completed Checkmarx One scan (CLI JSON) or
self-managed CxSAST scan (XML). Both formats support gzip. If you need the report,
[collect an existing scan with Codex](#collect-an-existing-scan-with-codex) or
[export one scan manually](#export-one-scan-manually).

## Preview, import and verify

From the matching checkout, preview the report with its verified Git URL.
Choose a source key for the product, tenant or instance, project and ref.
Reuse it for later exports from that stream.

```sh
report=/private/path/checkmarx-results.json
codex-security publish findings "$report" --to local --repository . \
  --provider checkmarx --source-repository-url https://github.com/example/project \
  --source-key checkmarx-one/example-tenant/example-project/main/sast \
  --dry-run --format json
```

For CxSAST, use the XML path and a key such as `cxsast/example-instance/example-project/main/sast`.
Check `report.scanId`, the SAST findings and any exclusions. If the preview
contains both findings and exclusions, a confirmed local import saves the
accepted findings and exits with status 1. Use the same file for confirmation
and retries. [Save or publish and verify](README.md#save-or-publish-and-verify).

## Collect an existing scan with Codex

In a trusted Codex session with the Codex Security plugin enabled, ask
`$publish-findings` to collect the full scan. The standalone collector requires
native Node.js 22.13 or later. If you use the npm package, follow its
[Node.js requirements](../../sdk/typescript/README.md#install).
Install Node.js and the vendor tools outside the scanned source tree. Verify
that their executable paths resolve to trusted locations outside that tree.
On POSIX the collector launcher requires the verified absolute Node.js path
in `CODEX_MCP_NODE_PATH`.

Automation can run `node "$plugin_dir/mcp/helpers.mjs" collect-checkmarx`
with the same collector flags using the installed plugin's directory.

> Preview the full Checkmarx One scan `SCAN_ID` for `example-project` on `main`.
> Its repository is `https://github.com/example/project`.

- **Checkmarx One** uses `cx` 2.3.23+ with your signed-in profile or a complete
  environment login. Use `CX_CONFIG_FILE_PATH` for a specific trusted profile.
  On mixed scans, `cx` retrieves all engines and may also generate an SCA package report.
- **CxSAST** uses Java, CxFlow 1.6.37+ and your trusted SAST-only profile with
  the `CxXml` writer. Verify the completed scan ID, project and owning team's full path
  in the selected server’s **Projects & Scans → All Scans** view before collection.
  CxFlow fetches by ID and exports the full XML even when issue-tracker filters are set.
  Session credentials require confirmation for that server. [CxSAST All Scans](https://docs.checkmarx.com/en/34965-46419-viewing-results-from-all-scans.html)

If you need a subset or your tools differ from the collector requirements
above, supply a native export from your usual environment. Keep reports in
a private directory outside the checkout.
[Supported sign-in and collection settings](../../plugins/codex-security/skills/publish-findings/references/checkmarx-import.md).

## Export one scan manually

For **Checkmarx One**, use the signed-in CLI from outside the checkout. Set
`cx_path` to the installed executable, `scan_id` to the selected scan, and
`report_root` to a private directory. Use the printed file after a successful export.
[Checkmarx One results](https://docs.checkmarx.com/en/34965-68640-results.html)

```sh
report_dir=$(mktemp -d "$report_root/checkmarx.XXXXXXXX") &&
  "$cx_path" results show --scan-id "$scan_id" --report-format json \
    --output-path "$report_dir" --output-name checkmarx-results &&
  printf '%s\n' "$report_dir/checkmarx-results.json"
```

For **CxSAST**, open the selected scan and choose **Create Report → XML**.
Review the result filters before generating the file. [Generate a CxSAST report](https://docs.checkmarx.com/en/34965-46423-generating-scan-result-reports.html).

## Identity and evidence

Checkmarx One combines `similarityId` and `data.resultHash` to identify each occurrence.
CxSAST uses the project, query, path similarity ID and ordered path nodes,
or the reported result location for a path without nodes. Moving a node can
create a new occurrence. [Checkmarx similarity IDs](https://docs.checkmarx.com/en/34965-205026-similarity-id.html)

The finding title is the Checkmarx query name. The scan ID, severity, rule,
CWE (when supplied) and Checkmarx triage state appear in the imported evidence.
CxSAST result state IDs use the Checkmarx One names, such as `TO_VERIFY`.
Custom state IDs retain their original text.
To trace a Checkmarx One result, read `evidence.source_data.row.data.nodes`.
For CxSAST, read `evidence.source_data.nodes` in order. If you use the
original `DeepLink` under `evidence.source_data.result`, check its server
against the CxSAST instance where you exported the scan.
The scan may cover a directory or archive. Its paths stay in the scanner
evidence until you establish how they map to the checkout.
