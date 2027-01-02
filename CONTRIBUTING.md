# Contributing

Start with [Where to make a change](#where-to-make-a-change) for source locations and checks. If you're filing a bug or feature request, [search existing issues](https://github.com/openai/codex-security/issues) first. Report vulnerabilities privately through the [security policy](SECURITY.md).

## Where to make a change

Start in the module that implements the behavior. Follow its callers if the
change affects another process, stored state, or package.

| Change                                          | Source to start with                                                                                                                                                                                                                   | Relevant checks                                                                                                                                                                                                                                         |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Documentation                                   | [User guides](docs/), [SDK and CLI guides](sdk/typescript/docs/sdk.md), and [examples](examples/README.md)                                                                                                                             | Run `node sdk/typescript/scripts/check-markdown.mjs` after [installing the SDK dependencies](sdk/typescript/TESTING.md#install-dependencies). Check examples from their stated working directory.                                                       |
| Plugin instructions                             | [Skills](plugins/codex-security/skills/) and shared [references](plugins/codex-security/references/)                                                                                                                                   | [Portable plugin source checks](AGENTS.md#keep-it-simple)                                                                                                                                                                                               |
| Artifact contracts and generated SDK models     | [Contract definitions](plugins/codex-security/mcp-app/src/artifact-contracts.ts), [canonical exports](plugins/codex-security/mcp-app/scripts/canonical-schemas.mts), and [model generator](sdk/typescript/scripts/generate-models.cjs) | [Canonical contract tests](plugins/codex-security/mcp-app/tests/test_canonical_artifact_contracts.ts), [MCP wire tests](plugins/codex-security/mcp-app/tests/test_compact_artifact_wire.ts), and [schema generation checks](#how-this-repository-works) |
| Deep Scan scheduling and workers                | Shared [engine, coordinator, and executor](plugins/codex-security/mcp-app/src/deep-scan/), used by the MCP server and SDK launcher                                                                                                     | [MCP tests](plugins/codex-security/mcp-app/tests/) and [direct SDK integration](sdk/typescript/tests-ts/direct-deep-scan.test.ts)                                                                                                                       |
| Durable scan state, checkpoints, and completion | [Workbench](plugins/codex-security/mcp-app/src/workbench/) and [Deep Scan persistence](plugins/codex-security/mcp-app/src/workbench/deep-state.ts)                                                                                     | [MCP tests](plugins/codex-security/mcp-app/tests/) and [SDK workbench integration](sdk/typescript/tests-ts/deep-scan-workbench.test.ts)                                                                                                                 |
| Helper routing and stored-finding operations    | SDK [runtime routing](sdk/typescript/src/runtime.ts), plugin [helper entrypoint](plugins/codex-security/mcp-app/helpers-main.ts), and [Node workbench commands](plugins/codex-security/mcp-app/src/workbench/commands.ts)              | [SDK runtime tests](sdk/typescript/tests-ts/runtime.test.ts) and [MCP workbench tests](plugins/codex-security/mcp-app/tests/)                                                                                                                           |
| Public CLI and SDK behavior                     | [CLI adapter](sdk/typescript/src/cli.ts), [SDK API](sdk/typescript/src/api.ts), and adjacent modules                                                                                                                                   | [SDK tests](sdk/typescript/tests-ts/) and the [installed-package checks](sdk/typescript/TESTING.md)                                                                                                                                                     |
| Markdown report rendering                       | [Scan report projection](plugins/codex-security/mcp-app/src/scan-report.ts) and [threat-model projection](plugins/codex-security/mcp-app/src/threat-model-render.ts)                                                                   | [Report tests](plugins/codex-security/mcp-app/tests/test_report_findings.ts) and [threat-model tests](plugins/codex-security/mcp-app/tests/test_threat_model_render.ts)                                                                                 |
| Packaged plugin contents                        | [Plugin manifest](plugins/codex-security/plugin-files.json) and [SDK plugin builder](sdk/typescript/scripts/build-plugin.mjs)                                                                                                          | [Package inspection and installed consumers](sdk/typescript/TESTING.md)                                                                                                                                                                                 |

For skill changes, keep evidence criteria, scope, and user choices in the skill.
If the executor or caller knows which instructions apply, pass them when invoking
it. Native skills and the SDK share the
[runtime instruction selector](plugins/codex-security/references/skill-runtime.md).
When adding or changing a command topic, update the selector and both
[shell catalogs](plugins/codex-security/templates/skill-runtime/). Use a
level-two heading for each topic; text before the first heading applies to every
topic in the catalog. Exercise the command on its supported platforms. For scan
workflow changes, check SDK custom validation against the installed skill.

The SDK and plugin share the TypeScript workbench for scan lifecycle and
storage commands. Put shared Deep Scan behavior in the plugin engine.
Change the MCP or SDK adapter when an entrypoint needs different behavior.

## How this repository works

Make plugin changes in `plugins/codex-security/`, the source for the Codex
Security plugin.

To inspect the bundled npm plugin, run `pnpm --dir sdk/typescript run build:plugin` from the repository root. The build writes `sdk/typescript/_bundled_plugin/`. Packaging also generates this directory during `prepack`. Leave this build directory out of commits.

Distributions can add a self-contained MCP App by placing a regular `mcp/local.html` file beside `mcp/server.mjs` after building the plugin and before starting the server. Rebuilds replace that directory. Restart the server to pick up document changes. The complete JSON-RPC response, including the escaped HTML, must fit the native client’s 16 MiB line limit.

The host must honor app-only visibility for `open_codex_security_local`. Plain MCP clients can still list and call it. The app declares no external connection or resource domains.

For readers that load one skill at a time, [security-references](plugins/codex-security/skills/security-references/SKILL.md) carries a copy of the plugin’s shared guides, schemas, examples and command templates. Edit the originals and run `node plugins/codex-security/mcp-app/scripts/generate-skill-references.mjs` to refresh the copies. When adding or removing a file, update both paths in `plugin-files.json`. The packaged plugin tests check that the copies match.

For compact artifact contracts, edit `plugins/codex-security/mcp-app/src/artifact-contracts.ts`. Shared finding and threat-model definitions are in `finding-detail-schemas.ts` and `threat-model-schema.ts`. [`artifact-schema-loader.ts`](plugins/codex-security/mcp-app/src/artifact-schema-loader.ts) projects model-facing MCP schemas.

The canonical findings, scan-manifest, and coverage exports are in `mcp-app/scripts/canonical-schemas.mts`; patch-risk exports and their static type are in `mcp-app/src/patch-risk-schema.ts`. Runtime validation uses the selected plugin's JSON schemas.

After changing a contract, run `node plugins/codex-security/mcp-app/scripts/generate-artifact-schemas.mjs`. MCP `typecheck` verifies that generated resources are current. SDK models are generated from the canonical JSON exports.

`pnpm --dir sdk/typescript run generate:models` updates the plugin's
`mcp-app/src/models.ts` and stages the shared sources for the SDK.
Edit shared helpers in the plugin. SDK prepare, build and test copy them
via `sdk/typescript/scripts/sync-patchflow.mjs`. The GitHub Action reads the
plugin's model types directly. The plugin normalizes historical findings in
`mcp-app/src/finding-normalization.ts`. Run `pnpm --dir sdk/typescript run types`
to check the generated models and helper contracts.

The SDK build reads Deep Scan setting names from
`plugins/codex-security/mcp-app/src/deep-scan-settings.ts`. If you build the
SDK from a sparse checkout, include this file alongside the plugin defaults
and severity rubric.

Model-based evaluations live in [`evals/`](evals/README.md), outside the plugin
source. CI runs deterministic triage checks and the Deep Scan iteration and
publication tests in the MCP suite.

See the [CI guide](docs/ci.md) for check selection, platform/version coverage,
required status checks, and test-runner qualification.

## Support for open-source projects

If you maintain an open-source project,
[open an issue](https://github.com/openai/codex-security/issues/new) with the
repository, your role, and what you need. Support is best effort. Scan only
repositories you trust and either own or have permission to assess.

## Report a bug

Include your CLI or SDK version, operating system, reproduction steps, and
the expected and observed behavior. Remove credentials, private code,
customer data, and security findings before posting.

## Suggest a feature or improve the documentation

Open an issue describing the problem and the workflow you want to support.
Use synthetic examples that contributors can reproduce and share publicly.

## Writing documentation

When you change how someone uses Codex Security, update the relevant guide and
[examples](examples/README.md) in the same pull request.

- Document commands, flags, and defaults in the [CLI reference](sdk/typescript/docs/cli.md).
- Explain API options and results in the [TypeScript SDK guide](sdk/typescript/docs/sdk.md).
- Describe how to use the plugin in [Security workflows in Codex](docs/agent-workflows.md).
- Update the [project configuration guide](docs/project-configuration.md) for
  settings and the [Action guide](github-action/README.md) for workflow inputs.

Start with the reader’s task. Use concrete verbs and direct instructions.
Show a working example and the result to expect before covering edge cases.
Run the example from the stated directory and check the defaults and caveats.
Cut hype, filler, and strings of adjectives that do not add useful information.

The [root README](README.md) is for human editors. Keep it focused on what
Codex Security does, how to get started, and where to learn more. As the human
author or reviewer, check that the overview is accurate and the quick start
still works. Write any necessary changes yourself and link to the detailed
guide. A new optional flag belongs in the CLI reference. A change to the first
scan command also needs a README update.

## Report a security issue

Report Codex Security vulnerabilities privately as described in
[SECURITY.md](SECURITY.md). Do not post vulnerabilities, exploit details,
credentials, or sensitive scan results publicly.

If a scan finds a vulnerability in another project, report it to that
project's maintainers through their security policy.

## Pull request labels

Keep pull request labels focused on release behavior and material platform
impact. Do not apply `area:*` labels to pull requests; describe the affected
surface in the title and description. Issues retain their existing area,
priority, and status labels. Existing maintainer triage labels can remain on
pull requests while they identify actionable, unresolved work.

Preserve the release labels `bug`, `enhancement`, `documentation`,
`breaking-change`, and `skip-release-notes`, including maintainer overrides.
Follow their [release-note and version semantics](RELEASING.md). Do not replace
manual `breaking-change` or `skip-release-notes` labels based only on the title.

Use `platform:windows` only when Windows-specific behavior is material to the
change. Dependabot uses `dependencies` across all package ecosystems. Labels
are not required to open, test, review, or merge a pull request.

## Testing plugin connectors

For changes to [Jira intake or tracking](docs/plugin-connectors.md), use synthetic findings in a designated QA project.

1. Verify the site, account and selected connection. Read a synthetic issue by key and through a project-scoped JQL search that spans more than one page.
2. Track a finding through the Atlassian app. Create an issue, repeat the operation to verify reuse, then update the approved fields. Read the issue back after each write and check for duplicates.
3. Try a missing connection and an account with insufficient access. Check that each failure explains how to recover and leaves the project without duplicate issues.

Record live checks separately from static tests. Keep account and project details, issue keys and raw tool responses private. Report product vulnerabilities through [SECURITY.md](SECURITY.md).

## Investigate a CI failure

Open the `node-ci` run for the PR revision that failed. The `ci` job reports
the overall result. Open the failing build, test shard, or validation job to
find the original error. If a later attempt passed, use the run's attempt
selector to inspect the first failure. From the command line,
`gh run view RUN_ID --attempt 1 --log-failed` shows that attempt's failed steps.

For a transient infrastructure failure, rerun the failed jobs after checking
the original logs. For a failed assertion, reproduce it on the reported
platform with the logged seed when available. See the [CI guide](docs/ci.md)
for check selection and the [SDK testing guide](sdk/typescript/TESTING.md)
for local reproduction.

## Dependency and release maintenance

Maintainers update package dependencies and committed lockfiles with the
affected source. The public release workflow installs those locked graphs,
tests the package, and publishes a verified artifact with npm provenance.

Check other dependency PRs for duplicate changes to manifests, lockfiles,
images and workflow pins. Review transitive changes against the current base,
revert unrelated changes, then run a frozen install and the affected tests.
For npm updates, [compare the archives](.github/scripts/npm-capability-review.md)
for new scripts, commands and native binaries. Review Incur separately because
even minor updates can change CLI parsing.

Give each shared action a named group with one exact pattern so workflow and
composite pins update together and Dependabot can find the group on rebase.

The [Oxlint rules](.oxlintrc.json) check promise and thenable handling, import
cycles, control flow, and expressions that can fail or silently lose precision.
A `default` branch counts as exhaustive for a switch over a union.
Install the pinned tools from the repository root with
`pnpm install --frozen-lockfile --ignore-scripts`. After
[installing the SDK and MCP dependencies](sdk/typescript/TESTING.md#install-dependencies),
return to the repository root and run `pnpm run lint`. For the GitHub Action, use Node 24, run
`npm ci --prefix github-action --ignore-scripts`, then run `pnpm run lint:action`.

Run `pnpm run knip` from the repository root. Unused production files and
value exports in the SDK, MCP app, or GitHub Action fail CI. The
[configuration](knip.ts) counts tests and build scripts as callers and
lists public and dynamically loaded entry points. Check for indirect callers
before removing an export. Keep declarations used within their own module
and remove only the `export` keyword.

Changes to workflows, composite actions, and operational shell scripts run
`workflow-quality` through `node-ci`. actionlint validates workflow syntax.
ShellCheck flags warnings and errors in workflow `run` steps. For tracked
operational scripts, CI also blocks informational diagnostics, including
command substitutions that hide a failed command's exit status (SC2312).
zizmor checks workflows and composite actions offline at
medium severity and above. To run these checks locally, use the versions in
`.github/workflows/workflow-quality.yml`.

```bash
SHELLCHECK_OPTS=--severity=warning actionlint
SHELLCHECK_OPTS=--severity=warning actionlint github-action/examples/*.yml
git ls-files -z -- '.devcontainer/*.sh' '.github/*.sh' 'docker/*.sh' 'github-action/*.sh' |
  xargs -0 shellcheck --severity=info --enable=check-extra-masked-returns
zizmor --offline --strict-collection --min-severity medium --config .github/zizmor.yml .github
```

The actionlint configuration preserves GitHub's supported release queue and
job-level cache syntax until the linter supports them. The zizmor configuration
records reviewed privileged triggers and their trust boundaries. Review these
exceptions when changing the affected workflows.

CI package builds and npm release validation require the production dependency
audit to pass. Run it locally with `pnpm --dir sdk/typescript run audit:prod`.
The audit checks production dependencies at the high-severity threshold.
Resolve high or critical advisories, or audit service failures, before retrying.

[GitHub Releases](https://github.com/openai/codex-security/releases) is the
canonical changelog. Maintainers should follow [RELEASING.md](RELEASING.md) to
prepare, publish, verify, or repair a release.

See the [SDK testing guide](sdk/typescript/TESTING.md) for local checks,
test conventions, and the required and experimental CI jobs.
