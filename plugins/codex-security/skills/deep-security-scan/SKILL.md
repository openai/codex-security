---
name: deep-security-scan
description: Run repeated Standard security scans of a repository or scoped path when the user requests a deep, exhaustive, or multi-pass audit. For changes to a PR, commit, branch or working tree, use security-diff-scan.
---

# Deep Security Scan

The host runs Standard audits and merges their findings. Workers in the same scan can exchange investigation leads and verify each other’s evidence. Later passes receive the titles and locations already reported. The host stops when consecutive audits add nothing new or the configured scan or time limit is reached. Its final report includes every accepted audit.

If your reader opens one skill at a time, use `$codex-security:security-references` for plugin files outside this skill.

Use the host-supplied scan runtime instructions for startup, progress, checkpoint storage and completion. For a native invocation, resolve the `deep-scan` topic as described in `../../references/skill-runtime.md` before reviewing source. Preserve authoritative ownership throughout the scan.

1. Preserve the exact authorized target, scope and user context. Follow `../../references/scan-prologue.md` for source access and recovery. `max_discovery_runs` counts each Standard scan, including failures and parallel scans. On resume, exclude runs interrupted by coordinator shutdown.
2. Follow `../../references/access-advisory.md` before launching the coordinator through the selected runtime instructions. Await its result, including any running tool cell. If the host returns a scan ID before completion, show it to the user and follow the host’s instructions to wait or rejoin in the owning thread. If the connection closes before the ID arrives, rejoin with the same arguments. Report a terminal failure with its saved results. For a policy refusal, identify the worker from its saved error when available. For worker startup diagnostics, read `references/worker-failures.md`. On explicit cancellation call `cancel_codex_security_scan({ scanId })` from the owning thread.
3. Return the result using the selected completion instructions. Distinguish a completed audit with zero findings from a deadline reached before any audit completed.

If the coordinator returns `resumeAvailable: true` or scan progress shows `pauseReason: "usage_limit"`, report the usage limit and scan ID and end the turn. After the allowance resets, call `start_codex_security_deep_scan` with that ID, the returned `resumeGeneration` and any original claim token. Rejoining by ID alone returns the pause details. If the checkout changed, ask the user to restore the scanned files or cancel and start a fresh scan. If the original checkout inventory is unavailable, the scan cannot resume. Start a fresh scan after the allowance resets. A successful resume reuses accepted reviews and starts fresh reviews for interrupted workers. After a pause, scan logs and usage omit the shared conversation because it can contain unrelated work. Worker records remain available and usage may be partial. The original deadline continues during the pause. Once it expires, resume publishes the evidence already available.

If the completed scan warns about checkpoints from unfinished reviews, tell the user those drafts may contain leads that still need verification. Keep them separate from confirmed findings.
