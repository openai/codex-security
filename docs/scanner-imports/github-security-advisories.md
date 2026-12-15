# Import GitHub Security Advisories

Import advisories from one repository or select entries in GitHub's
global advisory database. Each lists affected packages and version ranges.
For alerts about your project’s dependencies, see [Dependabot](github-dependabot.md).

## Try it in Codex

> Preview the security advisories published by `acme/payments`. Show me their
> GHSA IDs and affected packages. Stop before saving or publishing.

<a id="quick-start"></a>

## Preview in the terminal

From the project root, replace `OWNER/REPO`. For GitHub Enterprise, export
`GH_HOST` with your hostname first. Reuse the exact source key for later imports.

```sh
repo=OWNER/REPO
source_key="${GH_HOST:-github.com}/$repo/security-advisories"
```

Already have the full JSON array from `codex-security import github-advisories`?
Set `report=/private/path/advisories.json` and [preview it](#preview-the-report).

### Export from GitHub

Sign in with `gh auth login` and choose one command below. Keep the temporary
folder outside the project. Omit output filters, token limits, and
`--full-output` to keep the full JSON array.

#### Repository disclosures

This exports published advisories from the selected repository.

```sh
report=
out=$(mktemp -d) &&
  codex-security import github-advisories "$repo" --format json > "$out/advisories.json" &&
  report="$out/advisories.json"
```

- To list another state, add `--github-state draft`, `triage`, or `closed`.
- To select specific advisories, repeat `--github-advisory GHSA-xxxx-xxxx-xxxx`
  and omit `--github-state`. This can include drafts you can read.
  [Private advisory permissions](https://docs.github.com/en/rest/security-advisories/repository-advisories#list-repository-security-advisories)

#### Global advisories

Replace the example GHSA ID. Repeat `--github-advisory` for more IDs.
Here, `$repo` is the project you want to check.

```sh
report=
out=$(mktemp -d) &&
  codex-security import github-advisories "$repo" --github-advisory-source global \
    --github-advisory GHSA-2345-6789-cfgh --format json > "$out/advisories.json" &&
  report="$out/advisories.json"
```

### Preview the report

```sh
codex-security publish findings "$report" --to local --repository . \
  --provider github --source-key "$source_key" --dry-run --format json
```

### Save and verify

Check each GHSA ID and its source. Repository disclosures must match a
comparable Git remote when available or the selected Cloud repository.
[Save locally or publish to Cloud](README.md#save-or-publish-and-verify).

## Identity and evidence

Compare each advisory’s affected ranges with the versions installed in
your project to see if it applies.

Repository and global advisories stay separate even when they share a GHSA ID
and source key. Each links to its original disclosure. A global advisory has
no source repository. If GitHub returns the wrong ID or collection fails,
the command stops without returning a partial selection.

## Use the SDK

Call `importGitHubAdvisories()` with `repository: "OWNER/REPO"`. The default
is `{ source: "repository", state: "published" }`. For global entries, use
`{ source: "global", advisoryIds: ["GHSA-2345-6789-cfgh"] }`. Supply `githubHost`
and `githubToken` to override the GitHub CLI login and host.

- For local storage, pass `normalizeGitHubAdvisories(advisories, "local")` to
  `prepareNormalizedLocalImport()`.
- For Cloud, pass `normalizeGitHubAdvisories(advisories, "cloud")` to
  `prepareNormalizedExternalPublication()`.

If `source_data` includes the original disclosure, the import checks its
repository against the destination.
