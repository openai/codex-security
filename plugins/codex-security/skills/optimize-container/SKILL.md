---
name: optimize-container
description: Optimize a Dockerfile and test replacement images, or run a local demo with the Codex Security CLI.
---

# Optimize Container Image

Run only on explicit request. Locate a trusted, installed Codex Security CLI and Node.js 22+ outside the checkout. Use a clean, trusted PATH and the absolute CLI path in place of `codex-security` below. Never install or run a project-provided helper.

Read the workflow for this CLI version first.

```sh
codex-security optimize-container --skill
```

If unsupported, stop and explain that the user needs a CLI build with this command. Before building or running anything, confirm a disposable, resource-limited Linux Docker executor and obtain approval. Use its explicit Unix socket, an empty private Docker client config and no inherited contexts, builder settings or credentials. Never publish images or change a live deployment.

## Demo

Run `codex-security optimize-container --demo` and stop. Explain which checks actually ran. The synthetic orders fixture tests app and dev replacement, writes on group-writable storage and the dev shell. Its savings come from removing build-only data.

## Migration

Use one agent to propose and repair Dockerfile changes. The operator or a trusted harness owns the final plan, builds reviewed recipes and runs the CLI. Do not ask another model to judge a proposal. Use the CLI's top-level selection for each release.

1. Before pruning, ask which operations must survive, including rare and planned features. For each, require a named boolean success assertion on the original and both targets. For example, check that the exported PDF contains the expected localized text. Matching strings such as "disabled" cannot establish success. Reproduce failures on the original and reserve independent checks for the finalist. Preserve dependencies for any untested required feature and mark it unverified.
2. Match the original architecture and variant. Use inline `candidates` for development. Freeze the finalists before testing reserved operations. Save a reviewer-owned plan, the candidate ID array and separate reports in a fresh private directory outside the checkout and build context. Use `"proposal": "proposal.json"` and an independently supplied `validation` workload for the final `codex-security optimize-container --plan FILE`. Verify the same pair passed all checks. Without an independent check, mark the proposal unverified.
3. Use command mode for short-lived workloads. Check expected exit status, output and artifacts. Require fresh and replacement checks in both `deployments` and `devDeployments`, matching non-root identities and positive production `selected.savedBytes`. If an older CLI only checks the dev shell, replay the same workload with the dev ID as both candidate targets. Never combine winners from different pairs.
4. Report upgrades separately. Require `stateRead` and `stateWrite` on original-seeded volumes for each stateful target. Verify the old record before writing and reading a new one without changing ownership or permissions. If skipped, report “upgrade unverified.” If it fails, report the failure. Keep the original for that use case.
5. Rebuild the original and each app with the same representative change. Verify the change took effect. For measured costs, supply `updatedSource`, `updatedApp` and one reviewer-owned `updateValidation` workload. Assert a release-specific result that fails on the old version. Check `verified` for both the original and proposed app, including the actual migration on v1 state. A tiny final layer can conceal an expensive rebuild. Label estimates clearly when rebuilds are unavailable.
6. Compare an ordinary edit and a dependency refresh separately when possible. Start both from the same original and frozen pairs. Keep workloads and placement fixed. Report each decision and update cost. Explain any change in the winner and avoid assuming a release frequency.
7. For services sharing a host, compare whole `configurations` in one `services` plan. Include retaining original services where appropriate. Try putting common development tools below service-specific dependencies and copying frequently edited code last. Check the top-level decision and storage while keeping rollback copies. An individually smaller pair can duplicate another service's runtime.
8. When host counts are known, use top-level `hosts` with separate counts for `app`, `dev` and `shared`. Review `layerCosts.fleet`. Otherwise check both default savings and the 1 KiB near-tie rule. Allow temporary disk space for local Docker exports when zero-byte layers make shared costs ambiguous. Check `layerCosts.warnings` if a price stays unknown. Use optional `"transfer": "gzip"` for a separate compressed estimate. Check exit status and `startupLogs` when a service fails early. Review these diagnostics before sharing them.

Return the Dockerfile diff, probes, sizes, runtime identity and privileges, results by operation and deployment, rejected builds and coverage gaps. Explain the winner using both combined app/dev storage and production size including one update. Review `savings.blockers` for compatible pairs that did not qualify. Keep the original if no pair qualifies. Missing scan data means unknown. After interruption, inspect the disposable executor for leftovers and remove only resources owned by this run.
