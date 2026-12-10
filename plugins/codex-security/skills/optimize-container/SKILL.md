---
name: optimize-container
description: Explicitly request an experimental Dockerfile migration or a local demo using the Codex Security CLI.
---

# Optimize Container Image

Run only on explicit request. Locate a trusted, installed Codex Security CLI and Node.js 22+ outside the checkout. Use a clean, trusted PATH and the absolute CLI path in place of `codex-security` below. Never install or run a project-provided helper.

Read the workflow for this CLI version first.

```sh
codex-security optimize-container --experimental --skill
```

If unsupported, stop and explain that the user needs a CLI build with this command. Before building or running anything, confirm a disposable, resource-limited Linux Docker executor and obtain approval. Use its explicit Unix socket, an empty private Docker client config and no inherited contexts, builder settings or credentials. Never publish images or change a live deployment.

## Demo

Run `codex-security optimize-container --experimental --demo` and stop. Explain which checks actually ran. The synthetic orders fixture tests app replacement and the dev shell. Its savings come from removing build-only data.

## Migration

Follow the printed workflow with these acceptance criteria.

1. Before pruning, ask which operations must survive, including rare and planned features. For each, require a named boolean success assertion on the original and both targets. For example, check that the exported PDF contains the expected localized text. Matching strings such as "disabled" cannot establish success. Reproduce failures on the original and reserve independent checks for the finalist. Preserve dependencies for any untested required feature and mark it unverified.
2. Match the original architecture and variant. Validate **one finalist pair per plan** with immutable local image IDs. Save plans and separate reports in a fresh private directory outside the checkout and build context. Run `codex-security optimize-container --experimental --plan FILE` and verify the selected production and dev IDs match that pair.
3. If the comparator only checks the dev shell, replay the same source, probes, checks, state and environment with that dev ID as both candidate targets. If dev defaults to a shell, inspect both ENTRYPOINTs and set explicit service arguments compatible with the original and dev. Stop if the same service cannot run. Require both reports to select a candidate and production `selected.dev` to equal replay `selected.id`. Never combine winners from different pairs. Require fresh and replacement checks on both targets and positive production `selected.savedBytes`.
4. Report upgrades separately. The comparator seeds independent volumes per image. For a stateful upgrade, seed disposable volumes with the original, stop it, then start production on those same volumes without changing ownership or permissions. Verify the old record before writing and reading a new one. If skipped, report “upgrade unverified.” If it fails, report the failure. Keep the original for that use case.

Return the Dockerfile diff, probes, sizes, runtime identity and privileges, results by operation and deployment, rejected builds and coverage gaps. Keep the original unless all required checks pass. Missing scan data means unknown. After interruption, inspect the disposable executor for leftovers and remove only resources owned by this run.
