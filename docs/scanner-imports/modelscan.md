# Import ModelScan findings locally

Use a [saved JSON report](../../examples/modelscan/report.json) from a trusted
environment. [ModelScan](https://github.com/protectai/modelscan) loads settings
from the working directory. Avoid running it in an untrusted checkout.

From the checkout root, set `REPORT` to the report and `SOURCE_REPOSITORY_URL`
to a Git fetch remote’s HTTP(S) URL. The report’s `input_path` must be relative
to this checkout.

```sh
codex-security publish findings "$REPORT" --provider modelscan --to local \
  --repository . --source-repository-url "$SOURCE_REPOSITORY_URL" \
  --source-key example/project/models --dry-run --format json
```

Check the reported errors and skipped count (`--show-skipped` in ModelScan).
Zero scanned files fails the import. Replace `--dry-run` with `--yes` to
[save and verify](README.md#save-or-publish-and-verify).

Each source must identify one existing file. Ambiguous archive names fail.
Within a source key, file, archive member, scanner, module and operator identify
a finding. Identical issues share an `evidence.source_data.occurrences` count.
Conflicting matches are excluded. Reimports preserve omitted findings.

Custom parsers can still use `modelscan` with `prepareNormalizedLocalImport`.
Native `modelscan-json/v1` evidence requires the file reader to verify paths.
