# Import Checkmarx SAST findings

Use `--provider checkmarx` for a completed Checkmarx One scan (CLI JSON) or
self-managed CxSAST scan (XML). Both formats support gzip. If you need the report,
[collect an existing scan with Codex](#collect-an-existing-scan-with-codex) or
[export one scan manually](#export-one-scan-manually).

## Preview, import and verify

The [Codex Security CLI](../../sdk/typescript/README.md#install) can preview and
import saved reports without Checkmarx tools. If you use one Node.js installation
for both collection and import, choose a version supported by the CLI.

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
`$publish-findings` to collect the full scan. Install native Node.js 22.13+
and the vendor tools outside the scanned source tree. On POSIX, the standalone
collector needs `/bin/bash` with Node.js 22.13–22.14 or non-UTF-8 arguments.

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

### Automate collection

Follow the [collector setup instructions](../../plugins/codex-security/skills/publish-findings/references/checkmarx-import.md#before-launching-a-vendor-tool),
including the PowerShell steps on Windows.

On POSIX, set `node_path` and `plugin_dir` to the verified absolute paths of
the native Node.js executable and installed plugin. From a private directory
outside the checkout, list both products’ options without contacting Checkmarx.

```sh
CODEX_MCP_NODE_PATH="$node_path" \
  "$plugin_dir/scripts/launch_codex_security_mcp" --helper collect-checkmarx --help
```

To collect a scan, follow the [Checkmarx One](../../plugins/codex-security/skills/publish-findings/references/checkmarx-import.md#checkmarx-one)
or [CxSAST](../../plugins/codex-security/skills/publish-findings/references/checkmarx-import.md#self-managed-cxsast)
example. For local source, pass `--source-root` with its absolute path before
`one` or `cxsast` so the collector can exclude tools and profiles in that tree.
Use the printed report path for the [preview](#preview-import-and-verify).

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
