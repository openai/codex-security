# Evaluations

Start with the [deterministic triage checks](triage-finding/README.md#check-the-harness) or another suite's harness tests. They run locally without model calls. Model evaluations are opt-in and consume usage on the account you configure.

## Validation

Choose a suite by what you want to measure in [`cs validate`](../sdk/typescript/docs/validation.md).

| Suite                                                                   | What it measures                                                                                                                                                                           |
| ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [First-party findings](first-party-findings/README.md)                  | Compare verdicts and token usage across two CLI builds on the same findings.                                                                                                               |
| [Dependency validation](dependency-validation/README.md)                | Check dependency versions, caller reachability and the evidence behind each verdict. The [23 upstream cases](dependency-validation/README.md#pinned-upstream-suites) cover three projects. |
| [Package-to-application mapping](package-application-mapping/README.md) | Check which applications use a package across five synthetic checkouts.                                                                                                                    |

## Other evaluations

- [Container optimization](optimize-container/README.md) checks workload preservation, rebuild costs and shared layer selection. It includes an optional model comparison.
- [Lead scans](lead-scan/README.md) compare Standard and SARIF-only review on two applications using the same dependency.
- [Dependency severity](records/dependency-severity.mts) checks how the bundled rubric grades synthetic reports as attacker access, impact and deployment evidence change. To run it, [install the SDK and MCP dependencies](../sdk/typescript/TESTING.md#install-dependencies), run `pnpm --dir sdk/typescript run build` and `pnpm --dir sdk/typescript run build:plugin`, then run `node evals/records/dependency-severity.mts`. To select reports by title, use `node --test --test-name-pattern="Heap overwrite" evals/records/dependency-severity.mts`. Each selected report uses one authenticated model review with remote rubric lookup disabled.
- [Chain findings](chain-findings/README.md) checks whether a leaked token lets a customer perform a protected action in one service and why the same token fails in another.
- [Finding chains](finding-chains/README.md) compares Standard scans on cross-team payroll access and checks whether a browser frame that deletes a private note can also read it.
- [Triage finding](triage-finding/README.md) tests supported inputs, OSS calibration cases, and SastBench. It has its own package and lockfile.
- [Secret discovery](secret-discovery/README.md) checks whether the core audit finds synthetic credentials in source and includes them in its final findings.
- [Input bounds](input-bounds/README.md) checks whether Standard and Deep detect unbounded image resizing and unsafe input length conversion, with fixed controls for both.
- [Request signatures](request-signatures/README.md) checks whether Standard and Deep detect a valid signature that leaves out the request and a payment notification accepted without one, with fixed controls for both.
- [Signed payment retries](payment-retries/README.md) checks whether a new signed event for the same payment can credit a wallet twice.
- [Standard time budget](standard-time-budget/README.md) compares Standard scans with and without an advisory time allowance using synthetic vulnerabilities and safe controls.
- [Encryption and PQC audit](encryption-pqc-audit/README.md) compares paired synthetic cases for cryptographic settings, saved protocol evidence, key lifecycle and migration risk. It explains how to measure the value of the additional audit.
- [Workflow routing](workflow-routing/README.md) tests whether natural-language requests load the appropriate repository-installed skill. It stops before the skill runs.
- [Skill review fixtures](check-skills/README.md) test pre-install decisions for individual skill files and bundles, including cross-file behavior.

CI runs the deterministic triage, [container optimization](optimize-container/README.md#quick-checks), [finding-chains](finding-chains/README.md#check-the-fixture), [input bounds](input-bounds/README.md), [request signatures](request-signatures/README.md), [payment retries](payment-retries/README.md), [secret-discovery](secret-discovery/README.md#deterministic-checks), [time-budget](standard-time-budget/README.md#interpretation-and-checks), and [workflow-routing](workflow-routing/README.md#deterministic-checks) checks. The [MCP suite](../plugins/codex-security/mcp-app/TESTING.md) covers Deep Scan iterations, recovery, and publication.

## Build the evaluation tools

For secret discovery, Standard time budget, and workflow routing, [install the SDK and MCP dependencies](../sdk/typescript/TESTING.md#install-dependencies), then run these commands from the repository root. The type-check also needs the triage package's dependencies.

```sh
pnpm --dir evals/triage-finding install --frozen-lockfile
pnpm --dir sdk/typescript run build:evals
```

The build generates private declarations for the SDK internals and preflight helpers used by these evals. Rerun `build:evals` after changing those interfaces. The declarations are excluded from the npm package.

For Promptfoo triage and SastBench runs, use the [triage setup](triage-finding/README.md#set-up-the-runner).
