# `@openai/codex-security`

The CLI and TypeScript SDK scan repositories, selected paths, or Git changes
for vulnerabilities. You can validate findings, generate patches,
verify fixes, and export results as SARIF, JSON, CSV, or HTML. The package includes
the Codex runtime and security plugin.

## Install

On macOS, Linux, and Windows, use Node.js 22.x (22.22.2 or later),
24.x (24.15.0 or later), or 26.x.

The bundled plugin uses Node.js and SQLite for scans, imports, and saved
results. On Linux, the workbench uses Git and `/usr/bin/stat` to verify repository
identity. Scan output protection also uses `/usr/bin/flock` and
`/proc/self/fd`. On Windows, scan registration and resume use Windows
PowerShell to verify native directory IDs across Node.js upgrades. External
plugins keep their own requirements.

### Install the CLI

This package continues to provide `cs` and `codex-security`. For releases
published under both names, [Daybreak](docs/cli.md#daybreak-cli) is an
optional second installation. Existing projects need no changes.

```sh
npm install --global @openai/codex-security
```

The CLI runs as `cs` or `codex-security`. To skip the global install, use
`npx @openai/codex-security` in place of `cs` in the examples below.

### Install the TypeScript SDK

From your project directory, run:

```sh
npm install @openai/codex-security
```

Before 1.0, minor releases may change the public API.

## Authentication

Run `cs login` to sign in with ChatGPT. With a local SDK installation, run
`npx @openai/codex-security login` from your project. In CI, set
`OPENAI_API_KEY` or `CODEX_API_KEY` in the scan environment.
Some requests require [Trusted Access for Cyber](https://chatgpt.com/cyber).

## CLI

Run a scan from the repository you want to review. Add `--include-dependencies`
to [check installed and locked dependencies](docs/dependency-scans.md).

```sh
cs scan .
```

To scan only committed changes from `origin/main` to `HEAD`, run
`cs scan . --diff origin/main`. A completed scan exits with code `0` by default,
even when it finds vulnerabilities. Add `--fail-on-severity high` to exit with
code `1` for high or critical findings.

In a Git checkout, use `cs validate` to investigate a finding, an exact CVE
or a package. Use `--format md` for a Markdown report.

```sh
cs validate findings.json --format md
cs validate CVE-2019-10744
cs validate --package npm:lodash
```

## Run a scan from TypeScript

Run this ES module from the repository you want to scan.

```ts
import { CodexSecurity } from "@openai/codex-security";

const security = new CodexSecurity();
try {
  const result = await security.run(".");
  console.log(result.reportPath);
  console.log(`${result.findings.findings.length} findings`);
} finally {
  await security.close();
}
```

### Read results

By default, results are saved in the private Codex Security state directory.
Open the Markdown report at the CLI’s **REPORT** path or the SDK’s
`result.reportPath`. Reports and logs can contain source code, credentials, and
vulnerability details. Review them before sharing.

## Review audit events

Use `cs review-events` or `reviewSecurityEvents()` to assess CEF records in related
groups with optional historical context. Use `cs review-events --live` or
`monitorSecurityEvents()` to review a stream of CEF records or JSONL in windows.
Decisions screening requires `OPENAI_API_KEY`, even with a ChatGPT sign-in.
See the [batch format and SDK example](https://github.com/openai/codex-security/blob/main/sdk/typescript/docs/cli.md#review-audit-events)
for supported input formats and live review settings.

## Local security model

Scans run with your operating-system permissions. Start them with only the
credentials they need because subprocesses can inherit your environment.

## Documentation and security

- [CLI reference](https://github.com/openai/codex-security/blob/main/sdk/typescript/docs/cli.md) for scan options, authentication, and exports.
- [Scan for vulnerable dependencies](https://github.com/openai/codex-security/blob/main/sdk/typescript/docs/dependency-scans.md) using OSV advisories.
- [Scan with leads](https://github.com/openai/codex-security/blob/main/sdk/typescript/docs/lead-scans.md) (advanced).
- [Validate findings, CVEs and packages](https://github.com/openai/codex-security/blob/main/sdk/typescript/docs/validation.md) against your code and captured stacks.
- [SDK guide](https://github.com/openai/codex-security/blob/main/sdk/typescript/docs/sdk.md) for configuration, progress events, and the full set of examples.
- [Security policy](https://github.com/openai/codex-security/blob/main/SECURITY.md) for reporting vulnerabilities in this package privately.
