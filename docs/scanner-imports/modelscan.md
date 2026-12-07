# Import ModelScan model-file findings locally

[ModelScan](https://github.com/protectai/modelscan) checks serialized machine
learning models, such as pickle, PyTorch, Keras and TensorFlow files, for
operators that can run code when the model is loaded. Import its JSON report
into the local workbench with `--provider modelscan --to local`. This reader
does not support Cloud publication.

## Scan and preview

From the root of the checkout, scan the model files with a checkout-relative
path and save the JSON report in a private directory outside the checkout:

```sh
report_dir=$(mktemp -d "${TMPDIR:-/tmp}/modelscan.XXXXXX")
modelscan -p . -r json -o "$report_dir/modelscan.json"
```

ModelScan exits with status 1 when it finds issues; the report is still
complete. You can also scan a subdirectory or a single file, such as
`-p models`. ModelScan writes issue paths relative to the scanned directory, or
to the file's directory, and the reader resolves them from the checkout root.
A report from an absolute `--path` is rejected.

Set `SOURCE_REPOSITORY_URL` to the checkout's verified HTTP(S) clone URL. It
must match a configured Git fetch remote of the selected checkout. The report
does not identify the repository.

```sh
codex-security publish findings "$report_dir/modelscan.json" \
  --provider modelscan --to local --repository . \
  --source-repository-url "$SOURCE_REPOSITORY_URL" \
  --source-key "example/project/models" --dry-run --format json
```

Review the repository, source key, findings and exclusions. Remove `--dry-run`
to save, then run `codex-security findings imported . --format json` to read
back the stored evidence. See the
[synthetic report](../../examples/modelscan/report.json) for an example of the
accepted JSON.

## Identity and evidence

Each issue becomes one finding identified by its model file, archive member,
scanner, module and operator within the source key. Reuse the same source key
for later scans of the checkout. A repeat import updates matching evidence;
omitted findings remain stored. Duplicate issues are excluded rather than
choosing one row.

The finding title is ModelScan's description, such as
`Use of unsafe operator 'system' from module 'posix'`, and its severity is the
reported `LOW`, `MEDIUM`, `HIGH` or `CRITICAL` level. An issue inside an archive,
such as a PyTorch `.pt` file, is located at the archive file, and its member is
named in the description. Each model file must exist in the selected checkout.
The complete native issue is retained under `evidence.source_data.issue`.
ModelScan scan errors and skipped files are not findings and are not imported.
New local assessments start as `not_assessed`.
