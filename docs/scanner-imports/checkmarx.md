# Import Checkmarx SAST findings

Use a completed Checkmarx One scan (CLI JSON) or self-managed CxSAST scan
(XML). Both formats support gzip.

## Try it in Codex

> Preview `../reports/checkmarx-results.json` for
> `https://github.com/example/project` on `main`. Show me the scan ID, SAST
> findings and skipped results. Stop before saving or publishing.

Need a report? [Collect the full scan in Codex](#collect-an-existing-scan-with-codex)
or [export it yourself](#export-one-scan-manually).

<a id="preview-import-and-verify"></a>

## Preview in the terminal

From the project root, replace the report path and verified repository URL.
Reuse the same source key for this product, tenant, project and branch.

```sh
report=../reports/checkmarx-results.json
codex-security publish findings "$report" --to local --repository . \
  --provider checkmarx --source-repository-url https://github.com/example/project \
  --source-key checkmarx-one/example-tenant/example-project/main/sast \
  --dry-run --format json
```

For CxSAST, use the XML path and a key like `cxsast/instance/project/main/sast`.

Check `report.scanId`, findings and exclusions. Use the same file to
[save, publish or retry](README.md#save-or-publish-and-verify). If a local
import accepts some findings and skips others, it saves the accepted ones
and exits with status 1.

## Collect an existing scan with Codex

In a trusted session with the Codex Security plugin enabled, ask
`$publish-findings` to collect the full scan:

> Preview the full Checkmarx One scan `SCAN_ID` from `example-tenant` for
> `example-project` on `main` at `https://github.com/example/project`.
> Stop before saving or publishing.

Use a native Node.js 22.13+ runtime and vendor tools installed outside the
project. On POSIX, set `CODEX_MCP_NODE_PATH` to the verified absolute path
of the Node.js executable for the collector launcher.

Automation can run `node "$plugin_dir/mcp/helpers.mjs" collect-checkmarx`
with the same flags from the installed plugin. Both collectors fetch the
**full scan**. For a subset, supply a filtered export. Keep reports in a
private directory outside the checkout.

- **Checkmarx One** requires `cx` 2.3.23+ and a signed-in profile or complete
  environment login. Select a trusted profile with `CX_CONFIG_FILE_PATH`.
  Mixed scans retrieve all engines and may generate an SCA package report.
- **CxSAST** requires Java, CxFlow 1.6.37+ and a trusted SAST-only profile
  with the `CxXml` writer. Before fetching, confirm the scan ID, project and
  full team path on the selected server in [Projects & Scans → All Scans](https://docs.checkmarx.com/en/34965-46419-viewing-results-from-all-scans.html).
  Confirm session credentials for that server. Issue-tracker filters leave
  the XML export unchanged.

[Sign-in and collection settings](../../plugins/codex-security/skills/publish-findings/references/checkmarx-import.md)

## Export one scan manually

For **Checkmarx One**, run the [signed-in CLI](https://docs.checkmarx.com/en/34965-68640-results.html)
outside the project. Set `cx_path` to the installed executable, `scan_id` to
your scan and `report_root` to a private directory. Preview the printed file.

```sh
report_dir=$(mktemp -d "$report_root/checkmarx.XXXXXXXX") &&
  "$cx_path" results show --scan-id "$scan_id" --report-format json \
    --output-path "$report_dir" --output-name checkmarx-results &&
  printf '%s\n' "$report_dir/checkmarx-results.json"
```

For **CxSAST**, open the scan, choose [Create Report → XML](https://docs.checkmarx.com/en/34965-46423-generating-scan-result-reports.html)
and review the filters before generating the file.

## Identity and evidence

Checkmarx One identifies results by [similarity ID](https://docs.checkmarx.com/en/34965-205026-similarity-id.html)
and `data.resultHash`. CxSAST uses project, query, path similarity ID and
ordered nodes, falling back to location if there are no nodes. Moving a node
can create a new finding.

The query name becomes the title. Evidence includes the scan ID, severity,
rule, triage state and any CWE. CxSAST uses Checkmarx One state names such
as `TO_VERIFY` and preserves custom IDs.

<details>
<summary>Trace a result through the code</summary>

Read `evidence.source_data.row.data.nodes` for Checkmarx One or
`evidence.source_data.nodes` in order for CxSAST. Verify the server of any
CxSAST `DeepLink` in `evidence.source_data.result` before opening it. For
directory or archive scans, check how the scanner's paths map to the project.

</details>
