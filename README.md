# Codex Security

Codex Security finds and investigates potential vulnerabilities in your code. You
can use it in Codex, run scans from a terminal, or build security workflows with
the `@openai/codex-security` TypeScript SDK.

- **In Codex:** [choose a security workflow](docs/agent-workflows.md).
- [Review encryption and post-quantum migration needs](plugins/codex-security/skills/README.md#reviewing-encryption-and-pqc-readiness).
- [Try the experimental container optimization skill](plugins/codex-security/skills/README.md#optimizing-a-container-image).
- **In a terminal:** [install the CLI and scan your repository](#quick-start).
- **In CI or your own tools:** use the [TypeScript SDK](#typescript-sdk) or
  [GitHub Action](#github-actions).

## Features

- Scan a repository, selected paths, or Git changes. Deep scans repeat Standard
  scans and merge related findings, retaining the original observations.
- Validate findings, generate patches, and verify fixes.
- Draft a `SECURITY.md` policy and save threat models for review.
- Review scan history, classify severity with your own rubric, and suggest
  owners from source code and Git history.
- Preview third-party findings and save them locally. For supported report formats,
  you can also publish findings to Codex Security Cloud; see the
  [scanner import guides](docs/scanner-imports/README.md).
- [Track findings](docs/plugin-connectors.md) in Linear, Jira, or GitHub, or
  export findings as SARIF, JSON, or CSV.
- Run scans across repositories and components, in CI, or in containers.

## Use in Codex

Open your repository in a Codex session with the Codex Security plugin enabled,
then ask:

> Run a Codex Security scan on this repository, focusing on authentication and
> authorization. Return the saved report, source evidence, and coverage limits.

Review the saved report for findings and evidence, and the scan manifest for
scope and exclusions. You can then ask Codex to patch a finding or verify a fix.
More setup and follow-up examples are in [Security workflows in Codex](docs/agent-workflows.md).

## Quick start

Use Node.js 22.13.0+ within 22.x, or Node.js 24.x or 26.x. Install Python
3.10+ for full feature and platform support. Python 3.10 also requires `tomli`.
On Linux, the [bundled plugin](sdk/typescript/README.md#install) can start
and resume scans, import findings, and archive existing output without Python
when all requested operations have Node.js support.

Install the CLI globally and sign in:

```bash
npm install --global @openai/codex-security
cs login
```

Run your first scan from the repository directory:

```bash
cs scan .
```

Open the Markdown file at the **REPORT** path printed in your terminal. The
report contains the findings, and the manifest records requested and additional
path exclusions. Review reports and logs before sharing them because they can
contain source code, credentials, and vulnerability details. To return to the
latest completed scan, run `cs scans show` from the same repository. See
[scan scope and follow-up work](sdk/typescript/docs/cli.md#understand-scan-scope-and-follow-up-work)
for how to interpret the result.

`cs` and `codex-security` run the same CLI. If the short name conflicts with
another command, use `codex-security`. To skip the global install, or if npm
reports an `EEXIST` conflict, use `npx @openai/codex-security` in place of
`cs` for both login and scanning.

In CI, set `OPENAI_API_KEY` or `CODEX_API_KEY` in the scan process's environment.
Headless machines can also use [device or SSH login](sdk/typescript/docs/cli.md#authentication).

### Scan options

Choose a scope and scan mode:

```bash
# Scan selected paths.
cs scan . --path src --path tests

# Exclude a directory from the scan.
cs scan . --exclude-path examples/

# Scan committed changes from a base revision to HEAD.
cs scan . --diff origin/main

# Run a deep scan of the repository.
cs scan . --mode deep
```

`cs scan . --max-time 15` gives a Standard scan an advisory 15-minute
[investigation budget](sdk/typescript/docs/cli.md#set-investigation-time).
The scan can take longer to finish its report. In
[Deep Scan](sdk/typescript/docs/cli.md#configure-deep-scans), the same flag
limits discovery time. Run `cs scan --help` for scan options or `cs --help` for
all commands.

You can [choose a separate model for patching](sdk/typescript/docs/cli.md#choose-a-patch-model).

For an application spread across repositories, see
[review one system across repositories](sdk/typescript/docs/cli.md#review-one-system-across-repositories).
Use [bulk scans](sdk/typescript/docs/cli.md#bulk-scans) for independent repository
reviews in one resumable campaign.

Scans use existing root and component `SECURITY.md` guidance. To write or
revise it, see [Generate SECURITY.md](#generate-securitymd).

Some cybersecurity requests and protected findings require
[Trusted Access for Cyber](https://chatgpt.com/cyber). With bundled Codex, OpenAI
scans request Daybreak Blue when the selected model advertises it for your
credentials. See [Cyber access programs](sdk/typescript/docs/cli.md#select-a-cyber-access-program).

## TypeScript SDK

Install the package locally in your TypeScript project:

```bash
npm install @openai/codex-security
```

Create a client and run a scan:

```ts
import { CodexSecurity } from "@openai/codex-security";

const security = new CodexSecurity();

try {
  const result = await security.run("/path/to/repository");
  console.log(result.reportPath);
} finally {
  await security.close();
}
```

The [SDK guide](sdk/typescript/docs/sdk.md) includes deep-scan configuration,
validation, severity classification, owner suggestions, and result handling.

## Read existing Cloud findings

With Codex Security Cloud access, `$cloud-findings` can read findings, reports,
assignment and verification records, and scan status in Codex desktop or the
Codex CLI. [Set up the Cloud connection](sdk/typescript/docs/sdk.md#read-existing-cloud-findings)
for authentication details and a read-only example. Local scans work without a
Cloud connection.

## Generate SECURITY.md

The `policy` command drafts a new or revised `SECURITY.md`.
Add `--path` to select a component:

```bash
cs policy .
cs policy . --path services/api --knowledge-base architecture.md
```

The command saves a draft outside the repository. Review the diff and notes,
edit the draft, then copy only `SECURITY.md` to the displayed **Policy target**.
Keep the saved architecture and threat-model documents outside the repository.

Preserve any vulnerability-reporting instructions in your current policy. If
the command reports that the policy is up to date, you don't need to copy it.

Reporting instructions may also live in `.github/SECURITY.md` or
`docs/SECURITY.md`; preserve them, too. Those locations do not automatically
provide repository-wide scan guidance. See [policy locations and saved artifacts](sdk/typescript/docs/cli.md#generate-a-security-policy)
for details, including SDK usage and unanswered policy questions.

## Save and export threat models

Scans and policy generation save threat models with their results. Export a saved
model without starting another analysis:

```bash
cs export --scan SCAN_ID --artifact threat-model --output threatmodel.md
```

Without `--scan`, the command uses the current repository's latest completed
scan. You can also [export findings and SARIF for CI](sdk/typescript/docs/cli.md#exports-and-ci),
use the offline TypeScript API, or [export findings for ServiceNow Application
Vulnerability Response](sdk/typescript/docs/cli.md#export-findings-for-servicenow).

## GitHub Actions

To run a weekly repository scan on GitHub-hosted Ubuntu:

1. Add an OpenAI API key as the repository secret `CODEX_SECURITY_API_KEY`.
2. Copy the [weekly workflow](github-action/examples/repository.yml) to
   `.github/workflows/codex-security.yml`. Replace `REPLACE_WITH_REVIEWED_COMMIT`
   with the reviewed distribution commit SHA from an Action release.
3. To try the workflow before the next scheduled run, open **Actions → Codex
   Security repository → Run workflow**.

The example reports findings without failing the job and sets an estimated $5
limit per scan, which requests in progress can exceed. To configure severity
thresholds, pull request checks, or runners, follow the [Action guide](github-action/README.md).
Eligible accounts can also configure [Daybreak access](github-action/README.md#daybreak-access-and-refusals).

## Containerized bulk scans

The included [Docker Compose configuration](sdk/typescript/docs/cli.md#containerized-bulk-scans)
scans a list of repositories and keeps results and authentication between runs.
For individual CLI stages, the [workflow runner](docker/README.md#workflow-runner)
runs in containers and can connect to a separately deployed findings service.

## Findings storage and deduplication

Findings are stored locally and can be deduplicated or published to a custom
endpoint with `publish scan --to custom` and `--findings-url`; see the
[findings guide](sdk/typescript/docs/findings-service.md). The local `serve` command and
browser dashboard are no longer available; existing databases and scan artifacts
remain accessible.

Linked Git worktrees can [share scan history and saved findings](sdk/typescript/docs/cli.md#scan-history-and-reruns)
when their scans record the same repository generation in the same state
database. Keep `CODEX_SECURITY_STATE_DIR` stable to retain history and sign-in
scope.

## Other providers

Scans support OpenAI, Amazon Bedrock, OpenRouter, and Fireworks AI.
[Bedrock](docs/bedrock.md) uses AWS credentials and does not require a separate
OpenAI login.

For OpenRouter and Fireworks AI, set the provider's API key and
[choose a supported model](sdk/typescript/docs/cli.md#native-command-authentication-and-other-providers).

## Documentation

- [Online documentation](https://learn.chatgpt.com/docs/security/cli)
- [Agent workflows and recovery](docs/agent-workflows.md)
- [CLI reference](sdk/typescript/docs/cli.md)
- [Dependency exploitability](sdk/typescript/docs/dependency-exploitability.md)
- [Imported finding identity and evidence](docs/scanner-imports/schema-guide.md)
- [Project configuration](docs/project-configuration.md)
- [Validation providers](docs/validation-providers.md)
- [Tenzai validation](docs/tenzai-validation.md)
- [Examples](examples/README.md)

To report a vulnerability privately, follow the [security policy](SECURITY.md).

## Citation

Use **Cite this repository** on GitHub to copy an APA or BibTeX citation, or
download [CITATION.cff](CITATION.cff). Match the citation’s version to
`codex-security --version` and use the publication date from that version’s
`npm-vX.Y.Z` entry in [GitHub Releases](https://github.com/openai/codex-security/releases).
