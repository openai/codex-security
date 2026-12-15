# Import GitHub code scanning findings

Preview alerts from one repository and branch, or use a saved JSON report
from `codex-security import github`. Each alert includes the location GitHub
reported for that branch.

## Try it in Codex

> Preview GitHub code scanning alert #17 on the `main` branch of `acme/payments`.
> Show me the file and line GitHub flagged. Stop before saving or publishing.

Codex can use a GitHub connection. The CLI uses your separate `gh` login.

<a id="quick-start"></a>

## Preview in the terminal

From the project root, replace `OWNER/REPO`. For GitHub Enterprise, export
`GH_HOST` with your hostname first. Reuse the exact source key for later imports.

```sh
repo=OWNER/REPO
source_key="${GH_HOST:-github.com}/$repo/code-scanning"
```

Already have the complete JSON array? Set `report=/private/path/alerts.json`
and [preview it](#preview-the-report).

### Export from GitHub

Sign in with `gh auth login`. Use a token with **Code scanning alerts: read**
or a classic token with `security_events` (`public_repo` suffices for public
repositories). [GitHub permissions](https://docs.github.com/en/rest/code-scanning/code-scanning#list-code-scanning-alerts-for-a-repository)

By default, the command exports open alerts on the default branch. For a
different selection, add options before `--format json`.

- `--github-ref refs/heads/BRANCH` selects a different branch.
- `--github-state all` includes fixed and dismissed alerts.
- `--github-alert 17` selects an exact alert in any state. Repeat for more
  alerts and omit `--github-state`.

Keep the temporary folder outside the project. Omit output filters, token
limits, and `--full-output` to keep the full JSON array.

```sh
report=
out=$(mktemp -d) &&
  codex-security import github "$repo" --format json > "$out/alerts.json" &&
  report="$out/alerts.json"
```

### Preview the report

```sh
codex-security publish findings "$report" --to local --repository . \
  --provider github --source-key "$source_key" --dry-run --format json
```

### Save and verify

Check the repository, branch, and alert numbers. The repository must match a
comparable Git remote when available or the selected Cloud repository.
[Save locally or publish to Cloud](README.md#save-or-publish-and-verify).

## Identity and evidence

The host, repository, alert number, and Git ref identify a finding. The same
alert on two refs keeps separate evidence. The collector stops if GitHub
returns the wrong alert number or an instance on the wrong ref.

The alert URL opens GitHub. The selected instance supplies the file, line,
and commit. Dismissing an alert applies across branches, even if an instance
is open or fixed. A missing security rating stays `unknown` even when the
SARIF level is `error`.

## Use the SDK

Use your `gh` login or supply `githubHost` and a `githubToken` issued for
that host with code scanning read access. The host defaults to `GH_HOST` or
`github.com`.

<details>
<summary>Preview and publish alerts with TypeScript</summary>

```ts
import {
  importGitHubCodeScanningAlerts,
  normalizeGitHubCodeScanningAlerts,
  prepareNormalizedExternalPublication,
} from "@openai/codex-security";

const alerts = await importGitHubCodeScanningAlerts({
  repository: "example/project",
});
const prepared = await prepareNormalizedExternalPublication(
  normalizeGitHubCodeScanningAlerts(alerts, "cloud"),
  {
    provider: "github",
    repository: "https://github.com/example/project",
    sourceKey: "github.com/example/project/code-scanning",
  },
);
console.log(prepared.preview);
```

After reviewing the preview, call `await prepared.publish()`. If `source_data`
includes the original alert, the import checks its repository against the destination.

For a local import, pass the saved file to `prepareLocalExternalImport()`.
For alerts in memory, pass `normalizeGitHubCodeScanningAlerts(alerts, "local")`
to `prepareNormalizedLocalImport()` with `repository: "/path/to/project"`.
Local imports retain evidence that exceeds Cloud limits. Review the preview,
call `import()`, then check `listLocalExternalFindings({ repository })`.

</details>

### Validate the selected alerts

Validation sends the selected evidence to your configured model to check
against the matching project.

<details>
<summary>Check two alerts with TypeScript</summary>

```ts
import {
  CodexSecurity,
  importGitHubCodeScanningAlerts,
} from "@openai/codex-security";

const findings = await importGitHubCodeScanningAlerts({
  repository: "example/repository",
  alertNumbers: [12, 18], // Omit for all open alerts on the default branch.
  githubHost: "github.com",
  githubToken: process.env["GH_TOKEN"],
});

const security = new CodexSecurity();
try {
  for (const finding of findings) {
    const result = await security.validate({
      repositoryPath: "/path/to/repository",
      finding,
    });
    console.log(finding.url, result.disposition, result.outputDir);
  }
} finally {
  await security.close();
}
```

The SDK also accepts `state` (default `"open"`), `ref`, and `signal`. Without
a supplied token, it uses `gh`, including its token environment variables.

</details>
