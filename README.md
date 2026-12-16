# Codex Security

Codex Security is an open-source application security harness for finding,
validating, and fixing vulnerabilities in your code. You can use it in Codex,
run scans from a terminal, or build security workflows with the
`@openai/codex-security` TypeScript SDK.

- **In Codex:** [choose a security workflow](docs/agent-workflows.md).
- **In a terminal:** [install the CLI and scan your repository](#quick-start).
- **In CI or your own tools:** use the [TypeScript SDK](#typescript-sdk) or
  [GitHub Action](#github-actions).

## Quick start

Use Node.js 22.13.0+ within 22.x, or Node.js 24.x or 26.x. Install Python
3.10+ for full feature and platform support. Python 3.10 also requires `tomli`.
On Linux, the [bundled plugin](sdk/typescript/README.md#install) can start
and resume scans, import findings, and archive existing output without Python
when all requested operations have Node.js support.

Install the CLI globally and sign in.

```bash
npm install --global @openai/codex-security
cs login
```

Run your first scan from the repository directory.

```bash
cs scan .
```

Open the Markdown file next to **REPORT** to see the findings and
[scan scope](sdk/typescript/docs/cli.md#understand-scan-scope-and-follow-up-work).
Review reports and logs before sharing them because they can contain source
code, credentials, and vulnerability details.

### Scan options

Choose a scope and scan mode.

```bash
# Scan selected paths.
cs scan . --path src --path tests

# Skip findings confined to examples/. The scan can still read it for context.
cs scan . --exclude-path examples/

# Scan committed changes from a base revision to HEAD.
cs scan . --diff origin/main

# Run a deep scan of the repository.
cs scan . --mode deep
```

Run `cs scan --help` or see [scan options and output](sdk/typescript/docs/cli.md#scan-options-and-output).

Scans use existing root and component `SECURITY.md` files. To draft or update
one, see [Generate a security policy](sdk/typescript/docs/cli.md#generate-a-security-policy).

## TypeScript SDK

Install the package locally in your TypeScript project.

```bash
npm install @openai/codex-security
```

[Sign in](sdk/typescript/docs/sdk.md#authentication) if needed. Run this ES
module from the repository you want to scan.

```ts
import { CodexSecurity } from "@openai/codex-security";

const security = new CodexSecurity();

try {
  const result = await security.run(".");
  console.log(result.reportPath);
} finally {
  await security.close();
}
```

See the [SDK guide](sdk/typescript/docs/sdk.md).

## Codex

Open your repository in Codex with the
[Codex Security plugin](docs/agent-workflows.md#get-started) enabled. Try this prompt.

> Run a Codex Security scan on this repository, focusing on authentication and
> authorization. Return the saved report, source evidence, and coverage limits.

Review the saved report for findings and evidence, and the scan manifest for
scope and exclusions. You can then ask Codex to patch a finding or verify a fix.
More setup and follow-up examples are in [Security workflows in Codex](docs/agent-workflows.md).

## GitHub Actions

Use the weekly workflow to scan your repository on GitHub-hosted Ubuntu.

1. Add an OpenAI API key as the repository secret `CODEX_SECURITY_API_KEY`.
2. Copy the [weekly workflow](github-action/examples/repository.yml) to
   `.github/workflows/codex-security.yml`. Replace `REPLACE_WITH_REVIEWED_COMMIT`
   with the [full distribution commit SHA](github-action/README.md#quick-start)
   from an `action-vX.Y.Z` release.
3. To try the workflow before the next scheduled run, open **Actions → Codex
   Security repository → Run workflow**.

The example reports findings without failing the job and sets an estimated $5
limit per scan, which requests in progress can exceed. See the
[Action guide](github-action/README.md) for severity thresholds, pull request
checks, and runners.

## Inference Providers

Scans support OpenAI, Amazon Bedrock, OpenRouter, and Fireworks AI.
[Bedrock](docs/bedrock.md) uses AWS credentials and does not require a separate
OpenAI login.

For OpenRouter and Fireworks AI, set the provider's API key and
[choose a supported model](sdk/typescript/docs/cli.md#native-command-authentication-and-other-providers).

## Documentation

- [Get started with the CLI](https://learn.chatgpt.com/docs/security/cli)
- [Choose a task in Codex](docs/agent-workflows.md#choose-a-task)
- [Find a CLI workflow](sdk/typescript/docs/cli.md#find-a-workflow)
- [Validate findings, CVEs, and packages](sdk/typescript/docs/validation.md)
- [Import findings from another scanner](docs/scanner-imports/README.md)
- [Configure a project](docs/project-configuration.md)
- [Try a worked example](examples/README.md)

To report a vulnerability privately, follow the [security policy](SECURITY.md).

## Citation

Use **Cite this repository** on GitHub to copy an APA or BibTeX citation, or
download [CITATION.cff](CITATION.cff). Match the citation’s version to
`codex-security --version` and use the publication date from that version’s
`npm-vX.Y.Z` entry in [GitHub Releases](https://github.com/openai/codex-security/releases).
