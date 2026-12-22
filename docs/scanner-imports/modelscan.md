# Import ModelScan findings locally

Use a [saved report](../../examples/modelscan/report.json) from a trusted
environment. [ModelScan](https://github.com/protectai/modelscan) loads settings
from its working directory. Avoid running it in an untrusted checkout.

From the checkout root, set `REPORT` to the report path and `SOURCE_REPOSITORY_URL`
to a Git fetch remote’s HTTP(S) URL. The report needs a relative `input_path`.

```sh
codex-security publish findings "$REPORT" --provider modelscan --to local \
  --repository . --source-repository-url "$SOURCE_REPOSITORY_URL" \
  --source-key example/project/models --dry-run --format json
```

Check errors and skipped files (`--show-skipped` in ModelScan). For a report
with no issues, `summary.scanned` must show a positive `total_scanned` or a
nonempty `scanned_files` list. The reader rejects zero coverage and checks
supplied file counts against the file lists and issue totals by severity
against the original rows before grouping.
Each source must identify one file in the checkout.
Link targets must resolve inside it and have valid UTF-8 paths.
Replace `--dry-run` with `--yes` to [save and verify](README.md#save-or-publish-and-verify).

Within a source key, the file, archive member, scanner, module and operator
identify a finding. Identical issues share an `evidence.source_data.occurrences`
count. Conflicting issues are excluded at their original positions.
Reimports preserve omitted findings.

Custom parsers can still use `modelscan` with `prepareNormalizedLocalImport`.
Native `modelscan-json/v1` evidence requires the file reader to verify paths.
