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

- For a requested walkthrough, run `codex-security optimize-container --experimental --demo`. Label the orders fixture and its size savings as synthetic.
- For a migration, follow the printed workflow with the selected Dockerfile and build context. Ask which infrequent features must survive. Keep dependencies for untested required paths. Reproduce failures on the original before attributing them to migration. Reserve independent checks for the final build.
- Match the original architecture and variant on both targets. Run `codex-security optimize-container --experimental --plan FILE` with the reviewed plan. If the CLI only checks the dev shell, repeat with the dev image as both candidate targets and the same service command and probes. Require both deployments to pass on both targets.

Report size, runtime identity, privilege settings, rejected builds and coverage gaps. Keep the original unless a smaller pair passes all required checks. Missing scan data means unknown. After interruption, inspect the disposable executor for leftovers and remove only resources owned by this run.
