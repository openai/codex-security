<!-- release-version: 0.18.0 -->

<!-- release-section: highlights:start -->

## Highlights

If you run `cs patch` in standard mode (the default) or use `cs scan --patch`, check your installation before upgrading. The patch worker must be unable to overwrite its tools or configuration.

- **Patch results.** Snapshots use the selected Git worktree, even from a subdirectory. Patching stops if Git points to another checkout. If a batch stops before overlapping fixes can be rechecked, they’re marked `failed`.
- **Dependency alerts.** Rerun `cs dependency alerts` for RubyGems or NuGet projects. OSV matching now catches affected platform-specific gems and NuGet prereleases that 0.17.0 could miss.
- **Dependency findings.** The default severity rubric for Standard and Deep scans now asks reviewers to trace attacker input through the application and verify the impact on the affected build. A crash alone doesn’t establish control of the process or disruption of a shared service.
- **Scan costs.** Slow progress updates no longer delay `--max-cost` checks when indexed usage is available. If Deep Scan hits the limit and saving is interrupted, `cs scans resume SCAN_ID` saves partial findings and reports the original failure without another model turn.

<!-- release-section: highlights:end -->

<!-- release-section: upgrades:start -->

## Upgrade notes

**Breaking change for standard patches.** Install Codex Security, its bundled Codex and Node outside the entire checkout and any other directory the worker can write to, including shared `/tmp` when enabled. Unset `CODEX_CLI_PATH` if it selects a wrapper or a separate Codex installation. The override must resolve to the bundled native executable, directly or through its npm launcher. These restrictions don’t apply to scan-only or multi-pass runs.

Both Unix examples run from the same checkout. Set `VERSION` to the release you’re deploying.

```sh
# Before (0.17.0)
CODEX_CLI_PATH=/opt/codex/bin/codex ./node_modules/.bin/cs patch ./finding.md

# After
npm install -g --include=optional "@openai/codex-security@${VERSION:?}"
unset CODEX_CLI_PATH
"$(npm prefix -g)/bin/cs" patch ./finding.md
```

- **Patch runners.** Keep Codex homes and operator configuration outside writable directories. Use the built-in `workspace-write` policy. If tools need extra writable directories, list them in the user’s `sandbox_workspace_write.writable_roots` before the batch starts. A later request for broader access stops the batch. `TMPDIR`, `TEMP` and `TMP` alone no longer grant writes. See [sandbox setup for CI, Windows and containers](https://github.com/openai/codex-security/blob/2c190bec4a98c1a3bcf7f2e8743f07b7cce3d359/sdk/typescript/docs/cli.md#standard-patch).
- **File inputs.** Pass external findings, prompts, context and schemas by their direct paths. Directory links that lead outside an enclosing checkout are rejected even when you run from a subdirectory.

**Breaking change for MCP clients.** The CLI’s `info` tool now ignores client-supplied `config` and `c` arguments. Send `"arguments": {}`. To load a project file, set `CODEX_SECURITY_PROJECT_CONFIG` to its absolute path in the server environment and restart the server. Local `cs info --config FILE` and `cs info -c FILE` still work.

**Breaking change for TypeScript SDK users.** Code that omits a target’s identity or accepts only some callback inputs may no longer type-check.

- When calling `new DiffTarget`, supply both `base` and `head` for `refs` and omit `head` for `working_tree`. The factory methods keep their defaults.
- For sealed scan targets and fixtures, check `target.kind`. Use `revision` for `git_revision` and `snapshotDigest` for snapshots.
- Type executor, review runner and validation provider callbacks from their interfaces. Accept the full input union and narrow it inside the callback. Validation providers handle both strings and objects. Batch callbacks receive readonly arrays.

See the [TypeScript migration guide](https://github.com/openai/codex-security/blob/33fa4bf03baa3d02a50eccc5427b46b5d51d8cf3/sdk/typescript/docs/sdk.md#migrating-typescript-targets-and-callbacks) for examples.

<!-- release-section: upgrades:end -->
