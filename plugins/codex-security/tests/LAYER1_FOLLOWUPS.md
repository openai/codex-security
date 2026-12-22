# Layer 1 Deterministic CI Coverage

Maintainers use this backlog to track deterministic plugin test coverage. The [CI workflow](https://github.com/openai/codex-security/blob/main/.github/workflows/node-ci.yml) defines the active jobs, and the [CI guide](https://github.com/openai/codex-security/blob/main/docs/ci.md) explains when they run. Update this list when adding coverage or completing a deferred item.

## Covered

- **Plugin helper tests** cover scan contract finalization, diff and scoped-file worklist generation, and report format validation.
- **Schema tests** use Ajv to check Draft 2020-12 schemas and completed-scan examples, including RFC 3339 formats.
- **Plugin metadata tests** check required fields and file references in the plugin manifest, skill frontmatter, and agent interface YAML.
- **Prompt linting** requires a non-empty default prompt for each agent.
- **CLI tests** exercise `--help` and run major commands against temporary repositories and scan bundles without a model call.
- **Static checks** type-check plugin sources and tests. The build bundles the installed commands for Node.js.
- **MCP tests** render Deep Scan prompt templates using the dependencies pinned in the frozen lockfile.

## Deferred

These proposals are open. Each entry describes how to verify completion.

- **Full documentation reference validation:** add a checker for internal file paths, Markdown anchors, and documented command invocations. Completion means every plugin-local reference resolves and every documented command has a deterministic smoke test.
- **Expanded report and SARIF snapshots:** add larger artifact snapshots and platform-specific path portability fixtures. Completion means representative Windows, macOS, and Linux path cases are covered without platform-dependent golden churn.
- **Automated runtime budget enforcement:** the suite does not track its own historical runtime. Completion means CI records the Layer 1 duration and fails a stable regression threshold before its hard timeout.
- **Canonical plugin manifest schema:** replace the local manifest contract assertions when a centrally maintained Codex plugin manifest schema becomes available. Completion means this project validates against that schema and only keeps local assertions for Codex Security-specific invariants.

## Not Applicable

- **Model-backed evaluation execution:** deterministic dataset, generator, hydration, and scorer tests belong in Layer 1, but model-backed evaluation execution remains outside Layer 1.
