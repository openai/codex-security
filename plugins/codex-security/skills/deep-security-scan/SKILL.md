---
name: deep-security-scan
description: Run repeated Standard security scans of a repository or scoped path when the user requests a deep, exhaustive, or multi-pass audit. For changes to a PR, commit, branch or working tree, use security-diff-scan.
---

# Deep Security Scan

The host runs Standard audits and merges their findings. Workers in the same scan can exchange investigation leads and verify each other’s evidence. Later passes receive the titles and locations already reported. The host stops when consecutive audits add nothing new or the configured scan or time limit is reached. Its final report includes every accepted audit.

If your reader opens one skill at a time, use `$codex-security:security-references` for plugin files outside this skill.

Use the host-supplied scan runtime instructions for startup, progress, checkpoint storage and completion. For a native invocation, resolve the `deep-scan` topic as described in `../../references/skill-runtime.md` before reviewing source. Preserve authoritative ownership throughout the scan.

1. Preserve the exact authorized target, scope and user context. Follow `../../references/scan-prologue.md` for source access and recovery. `max_discovery_runs` counts each Standard scan, including failures and parallel scans. On resume, exclude runs interrupted by coordinator shutdown.
2. Follow `../../references/access-advisory.md` before launching the coordinator. Use the runtime instructions to start or rejoin the scan and share its ID.
3. Wait on the same running tool cell until it returns. Do not poll for unchanged progress or end the turn with a saved snapshot.
4. On explicit cancellation, call `cancel_codex_security_scan({ scanId })` from the owning thread. Report terminal failures with saved results. For a policy refusal, identify the worker from its saved error when available. For startup diagnostics, read `references/worker-failures.md`.
5. Return the result using the selected completion instructions. Distinguish a completed audit with zero findings from a deadline reached before any audit completed.

If the coordinator or scan progress returns `resumeAvailable: false`, explain that the original deadline cannot be verified. Ask the user to cancel the paused scan and start a fresh one after the allowance resets. Do not retry. If `resumeAvailable` is true, report the usage limit, scan ID, UTC `discoveryDeadlineAt` and whether time remains for discovery, then end the turn. After the allowance resets, call `start_codex_security_deep_scan` with that ID, the returned `resumeGeneration` and any original claim token. Rejoining by ID alone returns the pause details. If the checkout changed, ask the user to restore the scanned files or cancel and start a fresh scan. If the original checkout inventory is unavailable, the scan cannot resume. Start a fresh scan after the allowance resets. Before the deadline, resume reuses accepted reviews and can start fresh reviews for interrupted workers. After a pause, scan logs and usage omit the shared conversation because it can contain unrelated work. Worker records remain available and usage may be partial. The original deadline continues during the pause. After expiry, resume cannot start new discovery. Comparing and reporting saved evidence may still use tokens.

If the completed scan warns about checkpoints from unfinished reviews, tell the user those drafts may contain leads that still need verification. Keep them separate from confirmed findings.
