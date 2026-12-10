# Import ModelScan findings locally

Use a saved [ModelScan](https://github.com/protectai/modelscan) JSON report
from a trusted scan environment. ModelScan can load settings from the working
directory. Do not launch it from an untrusted checkout.

The report's `input_path` must be `.` or a file or directory path relative to
the checkout root. Set `REPORT` to the saved JSON file and
`SOURCE_REPOSITORY_URL` to the HTTP(S) URL of a fetch remote. Preview the
import from the checkout root.

```sh
codex-security publish findings "$REPORT" \
  --provider modelscan --to local --repository . \
  --source-repository-url "$SOURCE_REPOSITORY_URL" \
  --source-key "example/project/models" --dry-run --format json
```

Review the preview, then replace `--dry-run` with `--yes` to save. Read the
result with `codex-security findings imported . --format json`.
[Example report](../../examples/modelscan/report.json)

Each source must identify one file inside the checkout. For an archive, the
location links to the file and the description names the member. If colons
make two filenames possible, the import fails.

Within a source key, the file, member, scanner, module and operator identify a
finding. Reimports update matches and keep omitted findings. Identical issues
such as repeated Keras Lambda layers share one finding with the native issue
and its `occurrences` in `evidence.source_data`. Conflicting issues with the
same identity are excluded. The preview retains the original `issue_count`,
scanner `errors` and available `total_scanned` and `total_skipped` counts in
`report`. ModelScan includes the skipped count with `--show-skipped`.

ModelScan exit status 1 means it found issues, 2 means it encountered errors,
and 3 means it scanned no files. A report with zero files scanned fails to
import. If findings and errors occur together, review the diagnostics for gaps
in coverage before saving the findings.

Existing custom parsers can keep the `modelscan` provider and their own IDs
with `prepareNormalizedLocalImport`. Evidence marked `modelscan-json/v1`
requires the native file reader so it can verify the checkout.
