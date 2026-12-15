# Import SonarQube Cloud findings

Preview security issues for one project and branch or pull request. You can
also reuse a saved preview or [import an issue-search JSON file](#use-a-native-json-export).

## Try it in Codex

> Preview SonarQube Cloud issues `ISSUE_A` and `ISSUE_B` from project
> `example_project` on `main`. Show me which issues you’d import or skip.
> Stop before importing or publishing.

<a id="quick-start"></a>

## Preview in the terminal

From the project root, [sign in with `sonar auth login`](https://docs.sonarsource.com/sonarqube-cli/quickstart-guide#step-2-authenticate)
using an account with project browse access. Replace the project, branch,
and issue keys with values from Sonar's Issues view or the [SonarQube plugin](https://www.sonarsource.com/blog/now-available-sonarqube-plugin-for-codex/).

```sh
codex-security import sonar --sonar-project example_project --sonar-branch main \
  --sonar-issue ISSUE_A --sonar-issue ISSUE_B --dry-run --format json
```

- Repeat `--sonar-issue` to select issues in any state. Omit it for all open
  and confirmed security issues.
- For a pull request, replace `--sonar-branch main` with `--sonar-pull-request 42`.
  Omit both for the project's main branch.

Check the repository, branch or pull request, issue keys
(`local.findings[].source_finding_id`), and skipped issues (`local.excluded`).

**Keep the path in `capture`.** A preview saves a private copy of the
evidence, even for a saved input. Use the path the preview returns to
replay that selection without signing in to Sonar again.

## Import and verify

Choose one destination. Both options save the findings locally.

### Save locally

From the same project, use the local preview's `capture` path and confirm.

```sh
codex-security import sonar "/path/from/local-preview.json"
```

### Save locally and publish to Cloud

[Sign in to Cloud](../../sdk/typescript/docs/cli.md#preview-and-publish)
on a deployment that supports Sonar. Preview the upload using your local capture.

```sh
codex-security import sonar "/path/from/local-preview.json" --to cloud --dry-run --format json
```

Check the account, repository, environments, and skipped issues under `cloud`.
Use the **capture path from the successful Cloud preview** to confirm.

```sh
codex-security import sonar "/path/from/cloud-preview.json" --to cloud --format json
```

### Verify the import

[Check the saved findings](README.md#verify-the-import) using the preview's
local `repository` path. For Cloud, also check `cloud` and `cloudError`.
Scripts can pass `--yes` after review.

To resume an interrupted upload, reuse the approved capture and destination.
Preview again if the checkout, Git fetch URL, state directory, or destination changes.

## Project and repository selection

- Specify `--sonar-project` for a monorepo. Omit it only when the checkout's
  Git origin maps to a single project in the active organization.
- If a search exceeds 10,000 issues, select issue keys.
- If Sonar has no repository binding, Git uses an SSH alias, or Cloud finds
  no usable remote, verify the Git URL in Sonar. Pass it as
  `--source-repository-url` when previewing the capture. It must match at
  least one comparable remote if any exist.

[Codex Security import workflow](../../plugins/codex-security/skills/publish-findings/SKILL.md#sonarqube-cloud-issues)

## Use a native JSON export

Use one complete `GET /api/issues/search` page or all pages in order as a JSON
array for one project and branch or pull request. From the project root,
replace the URL with the verified repository URL. This example uses a new source key.

```sh
codex-security publish findings ../reports/sonar-pages.json --provider sonar \
  --to local --repository . --source-repository-url https://github.com/example/project \
  --source-key sonarcloud.io/example/example_project/branch/main --dry-run --format json
```

Native pages can omit the repository, branch, issue links, and file locations.
To update matching evidence from an earlier capture, reuse its `repository`
and exact `sourceKey` (`sonar:<hash>`) as `--repository` and `--source-key`.
Check `source.source_key` in the file preview. Replay the capture to retain its
details, or choose a separate key to keep both versions.
[Save or publish the report](README.md#save-or-publish-and-verify).

## Identity and evidence

Each issue key identifies a finding within one source and repository.
The title uses the rule name or key, the description uses the issue message,
and severity comes from the security impact or legacy vulnerability rating.

The capture links to the issue on the selected branch or pull request.
The primary file range requires a verified project base directory. Other
flow locations and messages stay in `evidence.source_data.issue.flows`.
