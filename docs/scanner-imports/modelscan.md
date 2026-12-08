# Import ModelScan findings locally

Run [ModelScan](https://github.com/protectai/modelscan) from the Git checkout
root with `-p .` or a relative file or directory path. Exit status 1 means it
found issues. Set `SOURCE_REPOSITORY_URL` to the HTTP(S) URL of a fetch remote.

```sh
report_dir=$(mktemp -d "${TMPDIR:-/tmp}/modelscan.XXXXXX")
modelscan -p . -r json -o "$report_dir/modelscan.json"
codex-security publish findings "$report_dir/modelscan.json" \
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
same identity are excluded. The preview retains the original `issue_count`
and scanner `errors` in `report`.

Existing custom parsers can keep the `modelscan` provider and their own IDs
with `prepareNormalizedLocalImport`. Evidence marked `modelscan-json/v1`
requires the native file reader so it can verify the checkout.
