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
   If the plugin returns `resumeAvailable`, report incomplete coverage, the scan ID, and the subscription limit. Stop this turn without sealing a report. After the allowance resets and the user asks to continue, pass the saved `scanId`, `resumeGeneration`, and any original `handoffClaimToken` to `start_codex_security_deep_scan` from the same thread. Rejoining by ID alone retrieves the pause. Keep the original checkout. Completed reviews are reused, and time spent paused counts toward the discovery deadline. Saved logs and usage omit the shared conversation after a pause, so usage totals can be incomplete. SDK-owned scans still stop at the limit.
4. On explicit cancellation, call `cancel_codex_security_scan({ scanId })` from the owning thread. Report terminal failures with saved results. For a policy refusal, identify the worker from its saved error when available. For startup diagnostics, read `references/worker-failures.md`.
5. Return the result using the selected completion instructions. Distinguish a completed audit with zero findings from a deadline reached before any audit completed.
