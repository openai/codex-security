# Import CrowdStrike findings locally

Use JSON from `fcs scan iac` in the CrowdStrike Falcon Cloud Security (FCS)
CLI 4.x. Each entry in `rule_detections` can include multiple detections.
Each detection becomes one local finding. Cloud uploads, older `violations`
reports and image scans are unsupported.

## Try it in Codex

> Preview the CrowdStrike report at `../reports/infra-scan-results.json` for
> this project. Check that the flagged files match the scan and show me the
> detections. Stop before saving.

<a id="preview-save-and-read-back"></a>

## Preview in the terminal

Run from the directory where FCS ran, even if you passed `--path infra`.
You can preview a saved report offline without installing FCS or using Git.
Replace the path and choose a source key for this project and branch.

```sh
codex-security publish findings ../reports/infra-scan-results.json \
  --provider crowdstrike --to local --repository . \
  --source-key example/project/main --dry-run --format json
```

If a file is missing or changed, check the directory, commit and line endings.
Each flagged file must match the report's `file_sha256`. Symlinks must stay
inside the project. If needed, [scan again](#create-the-report).

For a local scan, add `--source-repository-url https://github.com/example/project`
to include repository and configuration details. In a Git checkout, the URL
must match a fetch remote. Review the file locations, then
[save locally and verify](README.md#save-or-publish-and-verify).

## Create the report

From the project root, choose a private output directory outside the project.
FCS requires an existing directory whose name contains no dots.

```sh
reports=$(mktemp -d "${TMPDIR:-/tmp}/fcs-report-XXXXXX") &&
  fcs scan iac --path . --report-formats json --output-path "$reports"
```

FCS can exit with a nonzero status when it finds a match. Use the
`*-scan-results.json` path in `Results saved to file`.

For the [FCS GitHub Action](https://github.com/CrowdStrike/fcs-action), set
`report_formats: json` and `output_path`. Upload that directory as a workflow
artifact. Download it outside a checkout of the same commit and preview from
the directory corresponding to the workspace root.

### Scan a remote repository

Pin a `git::` scan with `?ref=` because FCS omits the commit from the report.
Use a URL without credentials. FCS can include them in `flags.path`.
For another branch, replace `HEAD` with `refs/heads/BRANCH`.

```sh
repository_url=https://github.com/example/project
checkout=/path/to/project
commit=$(git ls-remote "$repository_url.git" HEAD | cut -f1)
reports=$(mktemp -d "${TMPDIR:-/tmp}/fcs-report-XXXXXX") &&
  test -n "$commit" &&
  fcs scan iac --path "git::$repository_url.git?ref=$commit" \
    --report-formats json --output-path "$reports"
```

Once the report is ready, check out the same commit in a new directory.

```sh
git clone --quiet "$repository_url.git" "$checkout" &&
  git -C "$checkout" checkout --quiet --detach "$commit"
```

Set `--repository` to `"$checkout"`, or `"$checkout/infra"` if the URL ends in
`.git//infra?ref=...`. A `git::https://` report already identifies the
repository. Any supplied `--source-repository-url` must agree.

## Read the evidence

Each finding keeps the FCS version, rule and detection in `evidence.source_data`.
With a repository URL, Secret Management rules have kind `secret`. Other rules
have kind `iac`, with `reason` as the actual configuration and
`recommendation` as the expected configuration.

For a local Terraform module, FCS may report both the module file and the
call. Both are imported. For registry or Git modules, the location is the
calling file and the call line when `module_remediation` supplies it.

## Repeat an import

Reuse the source key for the same project and branch. FCS has no stable
detection ID. Moving a detection to a new line creates a
[new finding](schema-guide.md) and keeps the original.
