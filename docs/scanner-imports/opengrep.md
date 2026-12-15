# Import OpenGrep findings

Use OpenGrep JSON, plain or gzipped. A scan can return matches alongside
parse errors or timeouts. Check both before saving.

## Try it in Codex

> Preview `../reports/opengrep.json` for this project. Show me matches,
> skipped findings and scanner errors, even if there are no matches.
> Stop before saving or publishing.

<a id="quick-start"></a>

## Preview in the terminal

From the project root, use a saved report or [run OpenGrep](#run-opengrep).
Replace the URL with the project's HTTP(S) URL without credentials. Use a
separate source key for OpenGrep and reuse it for this project and branch.

```sh
opengrep_report=../reports/opengrep.json
codex-security publish findings "$opengrep_report" --to local --repository . \
  --provider opengrep --source-repository-url https://github.com/example/project \
  --source-key opengrep/example/project/main --dry-run --format json
```

Review the findings, exclusions and `report.errors`. A report with errors and
no matches fails to import. Keep `--provider opengrep` when you
[save locally or publish to Cloud](README.md#save-or-publish-and-verify).

## Run OpenGrep

Supply your rules and save the report privately outside the project. Use the
printed path for `opengrep_report`. Check the exit status and add
[`--verbose`](https://github.com/opengrep/opengrep/blob/main/src/osemgrep/cli_scan/Scan_CLI.ml)
to see skipped targets.

```sh
report_dir=$(mktemp -d) &&
  opengrep scan --config /path/to/rules.yaml --json --output "$report_dir/opengrep.json" . &&
  printf '%s\n' "$report_dir/opengrep.json"
```

## Provider identity and evidence

OpenGrep levels such as `ERROR` describe rule matches. Severity stays
`unknown`, which local imports and private Cloud inboxes accept. Cloud
repositories that require a known severity exclude these findings.

Both destinations store provider `semgrep` and scanner origin `OpenGrep`.
The rule, path and range identify a match. Moving it or changing how a Windows
path is spelled can create a [new record](schema-guide.md).

## Diagnostics and coverage

Keep the original report for scan diagnostics. Each finding keeps its rule,
message, scanner version, observations in `source_data.results` and error count
in `source_data.scan_error_count`.

In a Cloud preview, compare `findings` and `excluded` by `source_finding_id`.
An oversized trace can be skipped while others for the same match remain.
If those still exceed 256 KiB together, the whole match is excluded.
