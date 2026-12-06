# Layer 1 Deterministic CI Coverage

Maintainers use this backlog to track deterministic plugin test coverage. The [CI workflow](https://github.com/openai/codex-security/blob/main/.github/workflows/node-ci.yml) defines the active jobs, and the [CI guide](https://github.com/openai/codex-security/blob/main/docs/ci.md) explains when they run. Update this list when adding coverage or completing a deferred item.

## Covered

- **Python utilities:** unit and CLI tests cover scan contract finalization, diff and scoped-file worklist generation, and report format validation.
- The [canonical artifact tests](../mcp-app/tests/test_canonical_artifact_contracts.ts) use Ajv to validate Draft 2020-12 schemas and completed-scan examples, including RFC 3339 timestamps.
- **Plugin metadata:** the plugin manifest, referenced assets, skill frontmatter, and agent interface YAML are parsed and checked for required fields and file consistency.
- **Prompt linting:** agent default prompts are required to be non-empty.
- **CLI and harness dry runs:** Python command entry points support `--help`; major command paths run against temporary repositories and scan bundles without a model call.
- **Static checks:** Ruff checks the plugin scripts and tests. An isolated Python interpreter imports every module in `scripts/`.
- **MCP dependencies and templates:** CI installs the MCP package with its frozen lockfile; its deterministic tests exercise Deep Scan prompt-template rendering.

## Deferred

These proposals are open. Each entry describes how to verify completion.

- **Strict mypy hard gate:** the current scripts and tests have pre-existing strict-mypy errors. Enable the gate after reducing that baseline to zero; completion means `mypy scripts tests --strict` passes without suppressing real contract errors.
- **Full documentation reference validation:** add a checker for internal file paths, Markdown anchors, and documented command invocations. Completion means every plugin-local reference resolves and every documented command has a deterministic smoke test.
- **Expanded report and SARIF snapshots:** add larger artifact snapshots and platform-specific path portability fixtures. Completion means representative Windows, macOS, and Linux path cases are covered without platform-dependent golden churn.
- **Automated runtime budget enforcement:** the suite does not track its own historical runtime. Completion means CI records the Layer 1 duration and fails a stable regression threshold before its hard timeout.
- **Canonical plugin manifest schema:** replace the local manifest contract assertions when a centrally maintained Codex plugin manifest schema becomes available. Completion means this project validates against that schema and only keeps local assertions for Codex Security-specific invariants.

## Not Applicable

- **Model-backed evaluation execution:** deterministic dataset, generator, hydration, and scorer tests belong in Layer 1, but model-backed evaluation execution remains outside Layer 1.
