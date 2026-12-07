# Import ModelScan findings locally

Run [ModelScan](https://github.com/protectai/modelscan) from the root of the
Git checkout containing your serialized models. Use `-p .` or a relative path
to a directory or file. Save the JSON report outside the checkout.

```sh
report_dir=$(mktemp -d "${TMPDIR:-/tmp}/modelscan.XXXXXX")
modelscan -p . -r json -o "$report_dir/modelscan.json"
```

Exit status 1 means ModelScan found issues. Set `SOURCE_REPOSITORY_URL` to
the checkout's HTTP(S) clone URL. It must match a Git fetch remote, and each
reported model file must resolve to a file in the checkout.

```sh
codex-security publish findings "$report_dir/modelscan.json" \
  --provider modelscan --to local --repository . \
  --source-repository-url "$SOURCE_REPOSITORY_URL" \
  --source-key "example/project/models" --dry-run --format json
```

Review the preview and remove `--dry-run` to save. Run
`codex-security findings imported . --format json` to read the stored evidence.
See the [example report](../../examples/modelscan/report.json).

Within a source key, the model file, archive member, scanner, module and
operator identify a finding. Reusing the key updates matching findings and
keeps omitted findings. An archive finding links to the outer file and names
the member in its description.

ModelScan reports each Keras Lambda layer separately. Identical records count
as one input to the preview. Each finding retains the native record and its
`occurrences` count in `evidence.source_data`. Conflicting records with the same
identity are excluded. The preview includes the original `issue_count` and
scanner `errors` in `report`.
