# Import Semgrep findings

Use a Semgrep Code report from your terminal or CI, or collect findings from
[Guardian](#import-selected-guardian-findings) or the
[AppSec Platform](#collect-a-platform-project-and-branch).
Both local and Cloud imports are available. Use the same method for later
imports because IDs can differ.

## Try it in Codex

> Preview the Semgrep Code report at `../reports/semgrep.json` for this project.
> Show the rules and files that matched. Explain any skipped findings.
> Stop before saving or publishing.

<a id="quick-start"></a>

## Preview in the terminal

From the repository root, preview a **Code-only** JSON or self-contained
SARIF 2.1.0 report. Either can be gzipped. JSON keeps Semgrep’s severity and
available code snippets.

Replace the report path and Git URL. Use an HTTP(S) URL without credentials
and a source key that identifies the organization, project, and branch.

```sh
codex-security publish findings ../reports/semgrep.json --to local --repository . \
  --provider semgrep --source-repository-url https://github.com/example/project \
  --source-key example/project/main --dry-run --format json
```

Review the matches, exclusions, and source URL. If no findings were accepted,
check the URL against your Git remote yourself. Keep the same URL and key when
you [save locally or publish to Cloud](README.md#save-or-publish-and-verify).

<details>
<summary>Create a report or check a CI artifact</summary>

Run [Semgrep](https://docs.semgrep.dev/cli-reference) from the repository root
with your Code rules. Keep the report in a private directory outside the
checkout. Use the printed path in the preview above.

```sh
report_dir=$(mktemp -d) &&
  semgrep scan --config /path/to/sast-rules.yaml --json-output "$report_dir/semgrep.json" . &&
  printf '%s\n' "$report_dir/semgrep.json"
```

For `semgrep ci`, confirm the job scanned only Code. Its policy and baseline
determine which matches appear. Exit code 1 can mean the job found blocking
matches and produced a valid report. Scan errors or a failed SARIF invocation
stop the import. Recognized Supply Chain and Secrets results are excluded,
but SARIF can omit product labels.

</details>

**Already have finding IDs?** Follow the steps for the service that issued
them. [Hosted MCP](#import-selected-code-findings-from-the-hosted-mcp),
[Guardian](#import-selected-guardian-findings), and the
[Web API](#existing-platform-findings) use separate IDs.

## Collect a Platform project and branch

To import a whole project, set `SEMGREP_APP_TOKEN` to a read-authorized Web API
token. Run this outside the checkout with your project, deployment, full Git
ref, and local repository path. It collects all pages for one product and
previews the report locally.

```sh
report=$(mktemp ./semgrep-backlog.XXXXXX) &&
  codex-security import semgrep example/project --deployment example \
    --ref refs/heads/topic --semgrep-product sast --format json > "$report" &&
  codex-security publish findings "$report" --to local --repository /path/to/project \
    --provider semgrep --source-key example/project/topic --dry-run --format json
```

The default product is Code (`sast`). For Supply Chain, set `--semgrep-product sca`.
For AI-powered detection, use `ai_sast`. If the project lacks a repository URL,
add `--source-repository-url` with the verified HTTP(S) URL to `import semgrep`.

Check the IDs and exclusions, then
[save locally or publish to Cloud](README.md#save-or-publish-and-verify).
Keep the complete output of a successful collection. Retry if pages overlap,
fail, or change during collection.
[Handle rate limits](README.md#troubleshoot-semgrep-and-snyk-collection).

<details>
<summary>How collection checks pages and repository names</summary>

The collector disables server-side deduplication. Offset pagination can miss
changes, so it rechecks the first page’s membership on multi-page results.
The importer verifies the saved count, project, and ref. For a
`semgrep-platform-findings/v1` export, collect a fresh report and check the IDs.

- For SSH projects, `nativeProjectUrl` keeps the original URL and `project.url`
  holds its HTTP(S) equivalent. A supplied mapping stays in `sourceRepositoryUrl`.
  A missing native URL stays null in the evidence.
- A name alone can match the project name, Git URL path, or the final component
  of either. Another name needs a finding on any page that links it to the
  project ID or repository URL. Otherwise collection stops. The verified label
  and ID appear in `source_data.repositoryWitnessJson`.
- Supply Chain evidence includes available package versions, matching fix
  recommendations, and advisory IDs.
  [Semgrep Findings API](https://docs.semgrep.dev/api-reference/v1/findingsservice/list-code-supply-chain-or-ai-powered-detection-findings)

</details>

<details>
<summary>Import a collected report with the TypeScript SDK</summary>

With the [SDK](../../README.md#typescript-sdk) installed, save this code as
`preview-project.mjs`. To select a subset, filter `data.findings` before
preparing the import. Keep the original read count.

```js
import { readFile } from "node:fs/promises";
import {
  normalizeSemgrepPlatformFindings,
  prepareNormalizedLocalImport,
} from "@openai/codex-security";

const [file, checkout] = process.argv.slice(2);
const report = JSON.parse(await readFile(file, "utf8"));
const data = normalizeSemgrepPlatformFindings(report);
const prepared = await prepareNormalizedLocalImport(data, {
  provider: "semgrep",
  sourceKey: "example/project/topic",
  repository: checkout,
});
console.log(prepared.preview);
```

Run `node preview-project.mjs "$report" /path/to/project` in the shell
where you collected the report. After checking the preview, append
`await prepared.import()` and run it again with the same inputs.

</details>

## Import selected Guardian findings

[Sign in to Guardian](https://docs.semgrep.dev/semgrep-guardian/quickstart).
Specify Code or Supply Chain, deployment, repository, full Git ref, and exact IDs.

> Use Guardian to preview Code findings `101` and `103` for `example/project`
> on `refs/heads/main` in deployment `example`. Don’t save or publish them.

Guardian gives the repository name only. Verify its Git URL before saving.
Check the rule, message, ref, file, and starting line. Guardian defaults to
20 open or reviewing results and returns at most 1,000 per call. Include
state filters for closed or ignored findings. Missing or ambiguous IDs stop
the import.

<details>
<summary>Capture Guardian findings with the SDK and preview them with the CLI</summary>

Use your connected `guardianClient` in a private directory outside the checkout.
Keep the original filters and string IDs. For Supply Chain, use
`get_semgrep_supply_chain_findings`. You can also reuse a successful response
from the same request, keeping the original `structuredContent.findings` rows.

```js
import { writeFile } from "node:fs/promises";
import { collectSelectedSemgrepGuardianFindings } from "@openai/codex-security";

const capture = await collectSelectedSemgrepGuardianFindings(
  {
    request: {
      name: "get_semgrep_sast_findings",
      arguments: {
        deployment_name: "example",
        repository_name: "example/project",
        ref: "refs/heads/main",
      },
    },
    findingIds: ["101", "103"],
    sourceRepositoryUrl: "https://github.com/example/project",
  },
  { callTool: (request) => guardianClient.callTool(request) },
);
await writeFile("guardian.json", JSON.stringify(capture), {
  flag: "wx",
  mode: 0o600,
});
```

```sh
codex-security publish findings guardian.json --provider semgrep \
  --to local --repository /path/to/project --source-key example/project/main/guardian \
  --dry-run --format json
```

[Save locally or publish to Cloud](README.md#save-or-publish-and-verify)
with the same capture and key. For normalized imports, use `semgrep` and
keep each generated ID with the original row and scope. Each repository URL
must agree with the report’s mapping.

The original row is in `source_data.finding`. Guardian summaries omit end lines,
CWE IDs, package versions, and fix versions. To compare a Guardian finding with
one from the Web API, match deployment, project, product, full ref, rule, and
location before comparing the full ID strings.

</details>

## Import selected Code findings from the hosted MCP

Use Semgrep’s [hosted AppSec Platform MCP](https://docs.semgrep.dev/semgrep-appsec-platform/mcp)
(beta) for rule-based Code findings. You’ll need a Teams or Enterprise
account in the organization that owns the project. Trials qualify.

### Connect and capture

Add the read-only server. Skip the login command if the first command signs you in.

```sh
codex mcp add semgrep --url https://semgrep.dev/api/mcp/read-only
codex mcp login semgrep
```

Reload MCP servers or restart Codex. Ask Codex to list open Code findings for
your repository and full Git ref. Choose the IDs and a private directory
outside the checkout.

> Use the hosted Semgrep MCP to capture Code findings `101` and `103` from
> `https://github.com/example/project` on `refs/heads/main`. Save
> `/path/to/private/capture.json` for the Codex Security hosted MCP example.
> Stop before importing.

<details>
<summary>Required capture format and tool calls</summary>

1. Identify the organization with `semgrep_account`. Match the Git URL in
   `ProjectsService_ListProjects`, since display names may differ.
   Fetch the project with `ProjectsService_GetProject`.
2. Call `IssuesService_ListIssues` with `body.issueTypes: ["ISSUE_TYPE_SAST"]`.
   Set `body.filter.repositoryIds`, `refs`, and `ids` to the project ID, full
   ref, and requested string IDs. Follow cursors until all selected IDs are
   accounted for.
3. Save `deploymentId` (string), `ref`, `findingIds` (requested strings),
   `project` (from `structuredContent.project`), and `issues` (original selected
   `structuredContent.issues` rows). Copy the complete rows programmatically,
   including nested `issue` and sibling fields. For snippets or traces beyond
   the list response, inspect `IssuesService_GetIssue`.

</details>

### Preview, save and verify

Copy the [example script](examples/semgrep-hosted-mcp.mjs) into the private
directory with `capture.json`. In that directory, install the SDK used by
the example.

```sh
npm install @openai/codex-security@0.9.1
```

**Local preview.** In your own terminal, compare the intended fetch URL
(`git -C /path/to/checkout remote get-url origin`) with `project.url`.
Verify any custom transport helper’s target. Keep remote URLs out of the
chat because they can contain credentials. Pass the Git worktree root.

```sh
node semgrep-hosted-mcp.mjs capture.json /path/to/checkout
```

After checking the URL, checkout, and selected findings, save and verify.

```sh
node semgrep-hosted-mcp.mjs capture.json /path/to/checkout --save
./node_modules/.bin/codex-security findings imported /path/to/checkout --format json
```

<details>
<summary>Preview and publish the capture to Cloud</summary>

Your Cloud workspace needs Semgrep imports enabled separately from MCP access.
For a file-backed ChatGPT login, run these in the private directory and
choose the intended account. Keep this state directory for retries.

```sh
export CODEX_SECURITY_STATE_DIR="$PWD/cloud-state"
mkdir -p -m 700 "$CODEX_SECURITY_STATE_DIR" "$CODEX_SECURITY_STATE_DIR/codex-home"
CODEX_HOME="$CODEX_SECURITY_STATE_DIR/codex-home" codex login -c 'cli_auth_credentials_store="file"'
```

Preview with the connected repository URL. Use its Cloud ID if multiple
connectors share the URL.

```sh
node semgrep-hosted-mcp.mjs capture.json cloud https://github.com/example/project
```

If the repository resolves but the Semgrep source returns HTTP 400, check
workspace support. You can still use the capture locally. After reviewing
the account, destination, IDs, and exclusions, confirm the upload.

```sh
node semgrep-hosted-mcp.mjs capture.json cloud https://github.com/example/project --save
```

[Verify the receipt](README.md#verify-the-import). Keep the capture and key
for [retries](schema-guide.md#retry-a-cloud-submission).

</details>

## Existing Platform findings

To import **selected Code findings by Web API ID**, use a read-authorized
token. Save the original responses in a private directory outside the checkout.

1. Fetch the [project](https://docs.semgrep.dev/api-reference/v1/projectsservice/get-project-details).
   Check that its HTTP(S) URL matches the repository’s URL without credentials.
2. Request [findings pages](https://docs.semgrep.dev/api-reference/v1/findingsservice/list-code-supply-chain-or-ai-powered-detection-findings)
   for that deployment, project ID, and full ref (such as `refs/heads/release`)
   with `issue_type=sast` and `dedup=false`. Continue until you have every ID.
3. Pass the original response text to the SDK. Use positive decimal ID
   strings without leading zeros so 64-bit IDs stay exact.

Each selected finding must match the ref. Its repository URL and ID, when
present, must match the project exactly. Without a URL, both the project ID
and decoded URL path (such as `example/project`) must match. If projects
share a URL and ref, choose IDs from the intended project.

<details>
<summary>Save a selection and preview it from the CLI</summary>

Run this with the [SDK](../../README.md#typescript-sdk) in the private directory.
Include every required page in `findingsResponses`.

```js
import { readFile, writeFile } from "node:fs/promises";
import { selectSemgrepPlatformFindings } from "@openai/codex-security";

const selected = selectSemgrepPlatformFindings({
  deployment: "example",
  ref: "refs/heads/release",
  projectResponse: await readFile("project.json", "utf8"),
  findingsResponses: [await readFile("page-0.json", "utf8")],
  findingIds: ["101", "103"],
});
await writeFile("selected.json", JSON.stringify(selected), {
  flag: "wx",
  mode: 0o600,
});
```

```sh
codex-security publish findings selected.json --to local --provider semgrep \
  --repository /path/to/project --source-key example/project/release/platform --dry-run --format json
```

Check the repository, selected IDs, and exclusions.
[Save locally or publish to Cloud](README.md#save-or-publish-and-verify).

</details>

<details>
<summary>Preview a Cloud upload with the SDK</summary>

Run this beside `selected.json`. After checking the destination and exclusions,
call `await publication.publish()` on the prepared object to confirm.

```js
import { prepareExternalPublication } from "@openai/codex-security";

const publication = await prepareExternalPublication("selected.json", {
  provider: "semgrep",
  repository: "https://github.com/example/project",
  sourceKey: "example/project/release/platform",
});
console.log(JSON.stringify(publication.preview, null, 2));
```

For an in-memory selection, pass the result of
`normalizeSemgrepPlatformFindings(selected, repositoryUrl, "cloud")`
to `prepareNormalizedExternalPublication()`.

</details>

## Import selected Semgrep Platform SAST findings with the SDK

To preview [Web API responses](#existing-platform-findings) directly, use a
Node.js project outside the checkout with `@openai/codex-security` installed.
The SDK checks every row on each selected page for conflicting product data.
For rows with only shared fields, the `issue_type=sast` request establishes the
product.

<details>
<summary>Preview selected findings locally without creating a report</summary>

Save this as `preview-semgrep.mjs`. Replace the deployment, ref, Git URL,
source key, and IDs.

```js
import { readFile } from "node:fs/promises";
import {
  normalizeSelectedSemgrepPlatformFindings,
  prepareNormalizedLocalImport,
} from "@openai/codex-security";

const [checkout, projectFile, ...findingsFiles] = process.argv.slice(2);
const sourceRepositoryUrl = "https://github.com/example/project";
const selected = normalizeSelectedSemgrepPlatformFindings({
  deployment: "example",
  ref: "refs/heads/release",
  sourceRepositoryUrl,
  projectResponse: await readFile(projectFile, "utf8"),
  findingsResponses: await Promise.all(
    findingsFiles.map((file) => readFile(file, "utf8")),
  ),
  findingIds: ["101", "103"],
});
const prepared = await prepareNormalizedLocalImport(
  selected,
  {
    provider: "semgrep",
    sourceKey: "example/project/release/platform",
    repository: checkout,
  },
  { sourceRepositories: [{ url: sourceRepositoryUrl }] },
);
console.log(JSON.stringify(prepared.preview, null, 2));
```

Supply absolute paths to the checkout, project response, and all findings pages.

```sh
node preview-semgrep.mjs /path/to/checkout /path/to/reports/semgrep-project.json \
  /path/to/reports/semgrep-findings-1.json
```

After reviewing the repository, findings, and exclusions, append
`await prepared.import()` to a copy of the script and run it with the same
inputs. [Verify the import](README.md#verify-the-import).

The SDK checks the repository even if every finding is excluded. It skips
findings missing both a rule name and a message. Only repository-relative files
become locations. URI-like and directory-only paths remain in native evidence.

</details>

## Replay saved Platform findings

Keep the original Git ref, ID spelling and JSON types, and source key.
The deployment, project ID, product, full ref, and finding ID identify an
occurrence. Identical Web API Code findings share IDs across selections and
full collections. Use a separate key for CLI scans.

<details>
<summary>Repository matching, evidence, and retries</summary>

- Local preview checks named fetch URLs offline. If legacy metadata is
  unreadable, add a verified named fetch URL. Use canonical IP addresses
  (`127.0.0.1`, `[::1]`) and ASCII (Punycode) for internationalized SSH hosts.
- For a verified GitHub Enterprise repository, supply
  `sourceRepositories: [{ url, platform: "github" }]` during collection and
  local preparation. This allows standard GitHub path casing, SSH URLs, and
  `.git` suffixes. Use `platform: "gitlab"` for self-managed GitLab.
- `source_data.semgrepPlatformFindingJson` keeps the original finding and
  unmapped locations. Relative paths preserve literal backslashes. Reordering
  keys or changing equivalent numbers such as `2` and `2.0` leaves the record
  unchanged.
- Keep each SDK `source_finding_id` with its native row and original scope.
  Custom opaque IDs still require the scope in a marked Platform batch.
  Keep unrelated metadata separate.
- Cloud checks the project repository even for Supply Chain findings without
  a repository field. [Retry with the same account, selection, and destination](schema-guide.md#retry-a-cloud-submission).

</details>

## Evidence and identity

<details>
<summary>What a CLI or CI report keeps and how matches update</summary>

- JSON keeps the result, rule, CWE IDs, range, snippets, and ignored state
  when available. SARIF keeps the rule, result, traces, and fixes. A SARIF
  `error` imports as high even for critical Semgrep findings. Check Cloud
  exclusions for deeply nested traces. Keep the report for run-wide inventories,
  explanations, and timing. [Semgrep output fields](https://docs.semgrep.dev/semgrep-appsec-platform/json-and-sarif)
- With the same repository and source key, JSON `extra.fingerprint` or SARIF
  `matchBasedId/v1` lets a match move without creating a new record. If missing
  or marked `requires login`, the rule, literal path, and range identify the
  match. Moving it creates a new record. [Repeat imports](schema-guide.md)
- Direct artifact URIs and native `%SRCROOT%` paths supply locations. Path
  spelling, including backslashes, is preserved. Indexed artifacts and unresolved
  bases stay in raw evidence and need a fingerprint for identity.
- Pass `sourceRepositoryUrl` to the SDK’s JSON or SARIF normalizer. Pass the
  original SARIF repository references in the third argument’s `sourceRepositories`
  when calling `prepareNormalizedLocalImport`. For a verified custom GitHub
  host, use `{ url, platform: "github" }`.

</details>
