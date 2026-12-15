# Import Snyk findings

For dependency alerts, use `snyk test` JSON. It keeps each dependency path and
suggested fix. You can also use a [plugin export](#snyk-plugin-export),
[Open Source SARIF](#sarif-compatibility), or
[issues from a monitored Open Source or Code project](#existing-issues-from-snyk).
All support local and Cloud imports. Container, IaC, and SBOM results are unsupported.

## Try it in Codex

> Preview `../reports/snyk.json` from Snyk Open Source for this project.
> Show the affected packages, versions, and dependency paths. Explain any
> skipped findings. Stop before saving or publishing.

<a id="quick-start"></a>

## Preview in the terminal

From the repository root, preview an ungrouped Snyk Open Source JSON report.
Replace the path and choose a source key that identifies the project, branch,
scan target, and format. For a subdirectory scan, replace `root` with the
directory you scanned, such as `services/api`.

```sh
codex-security publish findings ../reports/snyk.json --to local --repository . \
  --provider snyk --source-key example/project/main/root/native-sca \
  --dry-run --format json
```

Check the advisories, package versions, and exclusions, especially license
findings. If the report lacks a Git URL, verify the project yourself.
[Save locally or publish to Cloud](README.md#save-or-publish-and-verify).

For repeat imports, reuse the preview’s exact repository path and source key.
Changing either creates separate records. Use a different key for each format.

<details>
<summary>Create a report with the Snyk CLI</summary>

Sign in to Snyk and run this from the directory containing `package.json`
with the project’s package tools installed. Keep the report in a private
directory outside the repository. Use the printed path in the preview above.

```sh
(
  dir=$(mktemp -d) || exit "$?"
  file="$dir/snyk.json"
  snyk_status=0
  snyk test --file=package.json --json-file-output="$file" >&2 || snyk_status=$?
  [ "$snyk_status" -le 1 ] || exit "$snyk_status"
  [ -s "$file" ] && printf '%s\n' "$file"
)
```

[`snyk test`](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
exits with 1 for vulnerabilities. Higher codes indicate failure. For multiple
projects under one root, replace `--file=package.json` with
`--all-projects --fail-fast` to avoid silently skipping failed projects.
An error in any project stops the import. Use separate reports and keys for
independent scan roots.

</details>

## Existing issues from Snyk

Set `SNYK_TOKEN` to a [read token](https://docs.snyk.io/developer-tools/snyk-api/authentication-for-api)
with [Issues API access](https://docs.snyk.io/developer-tools/snyk-api/reference/issues).
The command collects open and resolved issues across all pages, including
ignored issues.

- For Open Source package vulnerabilities, use the command as shown.
- For Code issues, add `--snyk-product code` to `import snyk`.
- For a regional deployment, add `--snyk-api-origin` with its documented API origin.

Run this outside the checkout. Replace the organization and project IDs, Git
URL, and local path. This creates a private file, collects the issues, and
previews them locally.

```sh
report=$(mktemp ./snyk-issues.XXXXXX) &&
  codex-security import snyk PROJECT_ID --org ORG_ID \
    --source-repository-url https://github.com/example/project \
    --format json > "$report" &&
  codex-security publish findings "$report" --to local --provider snyk \
    --source-key ORG_ID/PROJECT_ID --repository ./project --dry-run --format json
```

Check the repository, issue keys, and exclusions.
[Save locally or publish to Cloud](README.md#save-or-publish-and-verify)
with the same source key and matching repository.
[Handle rate limits](README.md#troubleshoot-semgrep-and-snyk-collection).

### Monitored project evidence and SDK selection

<details>
<summary>Collect, filter, or replay issues with the SDK</summary>

- `collectSnykIssues` defaults to Open Source. Match the API origin to the region
  configured for `SNYK_TOKEN`, even when passing it explicitly. For a private
  SSH target, supply verified `sourceRepositories` as described below.
- `readSnykFindings(path, "local")` reads `snyk-rest-issues/v2` reports (REST API
  `2026-03-25`) offline. Collect a fresh report to replace a v1 export.
- Open Code issues from a source control integration include repository paths
  and start lines. For resolved issues, closed locations, or projects monitored
  through the CLI or API, check `evidence.source_data.issueJson`.
- Filter the normalized `findings` array. Keep `snykRestContext` and each row’s
  generated `source_finding_id`, original issue, and `evidence.source_data`.
  The context can supply the verified project. Preserve the original target,
  repository URL, and integration relationship when present. Local records and
  Cloud previews include the verified project and any captured target.
- Keep each selection within one region, organization, project, and product.
  Separate source control integrations from CLI or API monitoring. For a custom
  projection without native evidence, supply your own stable IDs and repository
  URL and omit the hosted context.
- The issue key within that scope identifies a finding. Replaying identical
  evidence leaves its version unchanged. Whitespace, object key order, and
  equivalent numbers such as `2` and `2.0` do not matter. Strings and numbers
  remain distinct. A different capture updates the same row, even if older.
  [Resume an interrupted upload](schema-guide.md#retry-a-cloud-submission)
  with its saved evidence.

</details>

## Native CLI JSON

The package manager, manifest, advisory, package name and version, and dependency
path identify each occurrence. Paths are relative to the scan target.
For tests of public GitHub URLs, Codex Security checks the repository in
`path` against the destination and preserves any `#ref` in the
[original result](https://github.com/snyk/cli/blob/main/src/lib/snyk-test/legacy.ts).

## Snyk plugin export

From the repository root, ask the [Snyk plugin](https://github.com/snyk/studio-recipes/tree/main/plugins/codex)
to run `snyk-findings-export` for dependencies only (SCA). Save the
`snyk-findings-export/v1` bundle outside the checkout and
[preview it](#quick-start) with a key ending in `plugin-sca`.
The [skill](https://github.com/snyk/studio-recipes/blob/3752dd05a462184dcce44af3c247f287b41e35de/plugins/codex/skills/snyk-findings-export/SKILL.md#L15-L20)
scans the current workspace. Use a saved report for an earlier scan.
[Evo’s `query_issues`](https://docs.snyk.io/agent-security/evo-by-snyk/platform-surfaces/evo-mcp-server#policies-and-issues)
retrieves AI asset policy violations.

The [export](https://github.com/snyk/studio-mcp/blob/main/internal/oss/map.go)
keeps each selected record, ignored status, and collection context. It may
shorten descriptions or omit alternate dependency paths. See
`evidence.advisory_ids` for Snyk and CVE IDs. Paths are relative to the scan
target. Only clean workspaces with a known revision record a commit.

## SARIF compatibility

Use `--sarif-file-output` instead of `--json-file-output` in the scan above.
Keep the exit-code check and use a key ending in `sarif-sca`.
[Snyk groups occurrences](https://github.com/snyk/cli/blob/main/src/lib/formatters/open-source-sarif-output.ts)
by advisory and reports one package coordinate. Use self-contained SARIF with
direct manifest URIs. Indexed and base-relative locations are unsupported.

## Identities and provenance

A change in collection context, such as the plugin’s `issueCount`, can update
a saved finding. [How repeat imports work](schema-guide.md).

Known source URLs must match an external Git remote when available or the
selected Cloud repository. With only filesystem remotes or none, check the
local destination directory. Plugin and SARIF reports accept GitHub HTTPS
and standard SSH clone URLs.

<details>
<summary>Private Git hosts and archived project aliases</summary>

Use the checkout’s repository URL. The offline reader also recognizes aliases
from archived projects. For verified GitLab or GitHub Enterprise hosts, pass
the canonical HTTPS URL in `sourceRepositories: [{ url, platform: "gitlab" }]`
or use `platform: "github"` in the SDK dependencies. This allows standard SSH
clone URLs and the `.git` suffix. Pass the same list to
`readSnykFindings(path, "local", sourceRepositories)`.

</details>
