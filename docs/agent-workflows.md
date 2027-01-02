# Security workflows in Codex

Start with a repository scan to look for vulnerabilities. You can also use
Codex Security to investigate a reported finding, make a fix, or verify an
existing fix.

## Get started

With your repository open in Codex, find **Codex Security** in the desktop
plugin browser or enter `/plugins` in the interactive Codex CLI. Once the plugin
is installed and enabled, start a new chat. See the
[plugin quickstart](https://learn.chatgpt.com/docs/security/plugin) for host setup
and access requirements.

Ask for the task in plain language, including the repository or paths and any
security context:

> Scan this repository with Codex Security. Focus on authorization boundaries,
> use the existing SECURITY.md, and return the saved report and coverage limits.

The [task map](#choose-a-task) lists the skill names you can use directly. Local
scans work without a Cloud connection. To read saved Cloud findings, follow the
[Cloud setup](../sdk/typescript/docs/sdk.md#read-existing-cloud-findings).

The terminal package includes the plugin used by its own scans. You can follow
[the CLI quick start](../README.md#quick-start) without setting up an interactive
Codex plugin session.

### Check the marketplace plugin version

Manage updates in **Plugins** in the desktop app or `/plugins` in Codex CLI.
After updating, start a new chat to load the updated skills and tools. See the
[version and update guide](https://learn.chatgpt.com/docs/security/plugin#check-versions-and-updates).

In `codex plugin list --json --available`, find `codex-security` under
`installed` and read its `version` and `marketplaceName`. The `available`
array lists plugins you have yet to install. Each installed entry shows a single
version, even when its marketplace has a newer release.

If reinstalling returns the same version, report the marketplace name, the
returned plugin version, and the affected desktop app version or the output of
`codex --version`. The source manifest identifies the version in its checkout.
An npm upgrade updates the copy bundled with the standalone CLI.

## Choose a task

| Task                                                    | In Codex                                                                                                                                                                                                                                   | From the terminal                                                                                                     |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------- |
| Scan a repository or selected paths                     | Ask for a [Standard scan](../plugins/codex-security/skills/security-scan/SKILL.md) (`$security-scan`).                                                                                                                                     | `cs scan .` or `cs scan . --path src`                                                                                 |
| Review a PR, commit, branch diff, or working-tree patch | Ask for [`$security-diff-scan`](../plugins/codex-security/skills/security-diff-scan/SKILL.md) with the change to review.                                                                                                                   | `cs scan . --diff origin/main` for committed changes, or `cs scan . --working-tree` for local changes.                |
| Run repeated audits of the same target                  | Ask for [`$deep-security-scan`](../plugins/codex-security/skills/deep-security-scan/SKILL.md). Later audits use findings from earlier ones.                                                                                                | `cs scan . --mode deep`                                                                                               |
| Assess supplied findings against the source             | [`$triage-finding`](../plugins/codex-security/skills/triage-finding/SKILL.md) returns a verdict and any missing evidence for each claim.                                                                                                   | [`cs validate findings.json`](../sdk/typescript/docs/validation.md#check-first-party-findings) assesses each finding. |
| Validate a finding with an external provider            | Select a trusted file with a Continuum default for [automatic validation](validation-providers.md). Paid Tenzai tests require the CLI.                                                                                                     | `cs validate --scan SCAN_ID -c FILE --provider NAME OCCURRENCE_ID`                                                    |
| Compare saved assessments                               | Read [validation history](validation-providers.md#compare-saved-assessments) locally without contacting providers.                                                                                                                         | `cs validate --scan SCAN_ID --history`                                                                                |
| Shrink a container image                                | Ask [`$codex-security:optimize-container`](../plugins/codex-security/skills/optimize-container/SKILL.md) to preserve monthly exports and test an upgrade.                                                                                  | `cs optimize-container --skill`                                                                                       |
| Review encryption and PQC readiness                     | Use [`$codex-security:encryption-pqc-audit`](../plugins/codex-security/skills/encryption-pqc-audit/SKILL.md) to save verified vulnerabilities in Findings and report PQC migration work separately.                                        | Use the interactive Codex CLI with the plugin enabled.                                                                |
| Investigate a dependency alert                          | Give [`$resolve-dependency-alert`](../plugins/codex-security/skills/resolve-dependency-alert/SKILL.md) the alert and the checkout or image. It traces the dependency and proposes an upgrade or dismissal where the evidence supports one. | To retrieve a saved alert for that review, see below.                                                                 |
| Prepare a fix                                           | Ask [`$fix-finding`](../plugins/codex-security/skills/fix-finding/SKILL.md) to patch a specific finding in the affected repository.                                                                                                        | [`cs patch --scan SCAN_ID`](../sdk/typescript/docs/cli.md#patch-existing-findings)                                    |
| Check an existing fix                                   | Give [`$verify-fix`](../plugins/codex-security/skills/verify-fix/SKILL.md) the finding and current checkout.                                                                                                                               | [`cs verify-fix --scan SCAN_ID`](../sdk/typescript/docs/cli.md#verify-fixes)                                          |
| Track a validated finding                               | Give [`$track-findings`](../plugins/codex-security/skills/track-findings/SKILL.md) the finding and destination. See [plugin connectors](plugin-connectors.md).                                                                             | For completed scans, see [publishing to Linear](../sdk/typescript/docs/cli.md#publish-completed-scans-to-linear).     |
| Inspect a downloaded skill                              | [Review the skill before installation](#review-a-skill-before-installation) in a trusted Codex chat.                                                                                                                                       | Use the interactive Codex CLI with the plugin enabled.                                                                |

**Read a saved dependency alert.** Run `cs findings imported ./project --format json`
to list the records saved for that checkout. Give the relevant record to
`$resolve-dependency-alert` to check installed versions and upgrade options.
To bring in an alert from your scanner, use the [scanner import guides](scanner-imports/README.md).

A scan can discover findings; triage assesses findings you supply. To get a patch,
ask Codex to fix a specific finding. You can then verify the fix; the result is `fixed`,
`still_vulnerable`, or `inconclusive`, with supporting evidence.

For a Standard or diff scan in Codex, you can request a time allowance, such as
“spend 15 minutes reviewing this change.” This is advisory, and the saved deadline
is available when you resume. Before starting another Deep Scan, Codex lists any
active Deep Scans and asks whether to run them concurrently.

Existing root and component `SECURITY.md` files already guide scans. Use
[policy generation](../sdk/typescript/docs/cli.md#generate-a-security-policy)
to draft or update one.

To see which files and security assumptions still need review, ask Codex
**“Plan a thorough scan of HEAD and show me the board before starting workers.”**
On new [Thorough boards](../plugins/codex-security/skills/security-scan/references/thorough-mode.md),
you can follow a question such as “Does every caller check ownership?” from
the line that raised it to the evidence that answers it. Unanswered questions
stay visible even when a scan has no findings.

### Review a skill before installation

To review a skill before giving it to a coding agent, ask
[`$check-skills`](../plugins/codex-security/skills/check-skills/SKILL.md) directly:

> Use $check-skills on ../downloaded-skills before I install them in Claude Code.

Start the chat in a trusted workspace with the Codex Security checker enabled.
Keep the downloaded checkout outside the host's skill discovery paths and pass
its path to the checker. If you already opened the checkout as your workspace
or enabled its skills, start a clean chat with the target outside discovery.
The previous chat may have loaded its `AGENTS.md` or a replacement checker.

Pass a file, an extracted bundle, a checkout containing several skills, or the
skill text. The checker returns **PASS**, **REVIEW**, **BLOCK**, or **INCOMPLETE**
for each skill, with source evidence and coverage limits. Pass the whole folder
to include helpers and references; a file review covers only that file. The
checker does not install the skill or require the plugin MCP server.

## Read the result

Once the Standard scan has drafted its findings, it gives a fresh investigator
their titles, summaries and locations to check against the source. The parent
does this review when working alone. One weakness can give a caller what they
need to exploit another. For example, a leaked job identifier may let a member
download another team's private output if the download checks only the
identifier. The scan reports the complete sequence alongside the individually
fixable findings and grades it from the member's starting access.

To skip the extra review for vulnerability chains, run `cs scan . --no-chaining`.
The scan still validates each finding and assesses its impact.

Open the report at the path in the completion summary for each finding's source
locations and validation evidence. Additional exclusions are recorded in
`scan-manifest.json` under `scan.review.excludedPaths`. The [retained scope list](#check-a-revision-range-scan-for-missing-files)
shows which files were selected for discovery.

For new plugin-managed output, set `CODEX_SECURITY_SCAN_ROOT` to override the
scan directory root. The default is `scans/` under `CODEX_SECURITY_STATE_DIR`,
which defaults to `$CODEX_HOME/state/plugins/codex-security`. Relative overrides
resolve from the plugin directory. Existing scans keep their saved paths.

If the workbench refuses to reuse a checkout's history after a macOS volume
remount, see [how to inspect saved findings and start a separate CLI history](../sdk/typescript/docs/cli.md#rescan-a-checkout-with-unverified-history).
The plugin also uses `CODEX_SECURITY_STATE_DIR` if its host passes the setting
when it launches the MCP server. It selects history for every checkout that
server handles. Changing `CODEX_SECURITY_SCAN_ROOT` alone leaves the same
history database in use.

For consistent storage across processes, use a stable absolute path outside
the scan target. On Linux, avoid `/proc/self/cwd` and symlinks through it.
The MCP server and workbench can have different working directories, so the
same setting can point to different locations.

A report with zero findings can still list exclusions or unresolved questions.
Static triage reports what the source supports. An inconclusive fix verification
identifies what evidence would resolve the question.

For automation, scan exit codes distinguish these outcomes:

- `0`: the scan completed without triggering a configured findings threshold.
- `1`: findings meet the configured `--fail-on-severity` threshold.
- `2`: execution, target-integrity, or required-output failure.

Coverage gaps and investigation notes do not by themselves fail a completed
scan. See [scan output](../sdk/typescript/docs/cli.md#scan-options-and-output)
and [SDK results](../sdk/typescript/docs/sdk.md#read-results) for the saved fields
and failure output.

### Check a revision-range scan for missing files

If your scan retained `artifacts/02_discovery/in_scope_files.txt`, open it in
the saved results directory. It lists the paths selected for discovery. For a
scan between two commits, find `baseRevision` and `headRevision` under
`scan.target` in the saved `scan-manifest.json`. In your Git client, compare
the two commit trees directly (`base..head`). A three-dot PR comparison uses
the merge base and can show different files when the commits have diverged.
Current diff scans select regular text files regardless of extension. Git can
also list changes to binary files, symlinks, and submodules.

#### Missing Perl files with plugin 0.1.32

Plugin 0.1.32 could omit changed Perl files (`.cgi`, `.pl`, `.pm`, and `.t`).
CLI 0.3.0 was the first release to bundle the fix. To repeat the scan with
that version or later, use a clean, full checkout at the original head.
Select the same two commits from your repository,
passing the base to `--diff` and the head to `--head`. See the
[CLI quick start](../README.md#quick-start).

## Give an agent CLI guidance

The full plugin, generated CLI skills, and CLI MCP registration serve different
purposes:

| Integration           | What it provides                                                                                                       |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Codex Security plugin | The security workflow skills above, their MCP tools, and optional connected apps.                                      |
| `cs skills add`       | Generated guidance for an agent using CLI commands. This does not install the full security plugin.                    |
| `cs mcp add`          | The CLI's read-only `info` tool. It does not expose scan or patch tools; this transport cannot cancel active commands. |

An agent using the terminal can discover current commands and their schemas:

```bash
cs --llms
cs scan --schema --format json
cs scan --help
```

Choose a [connected app or CLI integration](plugin-connectors.md) for your
destination. See the [CLI reference](../sdk/typescript/docs/cli.md#command-discovery-and-integrations)
for command discovery and output formats.

## Troubleshoot setup

| Symptom                                                  | Next step                                                                                                                                               |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cs` is missing or opens another program                 | Check that npm’s executable directory is on `PATH`, or use `codex-security` or `npx @openai/codex-security`. See [CLI setup](../README.md#quick-start). |
| Codex shows CLI guidance but no security workflow skills | Install and enable the full plugin in your host, then start a new chat.                                                                                 |
| A skill is visible but its scan tools are unavailable    | Check the plugin server’s setup error and resolve it before starting a scan.                                                                            |
| A macOS helper reports `different Team IDs`              | Update the affected CLI or plugin. For a pinned version, select a compatible [helper Node runtime](../sdk/typescript/docs/cli.md#helper-node-runtime).  |
| Authentication fails on a headless machine               | Use [device or SSH login](../sdk/typescript/docs/cli.md#authentication), or configured API credentials for CI.                                          |

Deep Scan workers save results through a separate MCP server, `cs_artifacts`.
If Deep Scan reports that `cs_artifacts.record_codex_security_scan_draft` is
unavailable, check `enabled`, `enabled_tools`, `disabled_tools` and
`omit_tools_from` for that server in the worker's user, profile and trusted
project settings. If your organization
restricts MCP servers, ask your administrator to verify the executable and
ordered arguments shown in the error against the trusted plugin installation
and the MCP allowlist. Workers can save results with read-only file access.

When direct calls are hidden, Deep Scan checks whether the worker can still
use tool search or code mode to save results. If it can't determine the
model's capabilities, it lets the worker start. If `result.json` is missing,
check the worker's last observed draft call and any tool error. A call that
wasn't observed may still have run.

## Follow reviewed findings during a scan

In a host with the Codex Security plugin, call
`list_codex_security_finding_updates` with the local scan's `scanId`.
Standard and Diff scans publish findings from accepted review checkpoints.
Deep publishes findings after the coordinator commits a merged batch of
completed passes. Individual workers can finish before that batch appears.

Older CLI and SDK scans between two Git revisions didn't record whether
they ran locally or on a host. The feed rejects requests for those scans.
You can still open their saved results.

The first page starts at the beginning. Pass its `nextCursor` as
`afterCursor` on the next call. Drain pages while `hasMore` is true. While
the scan is running, poll again from the last cursor, even after an empty
page. Keep a separate cursor for each scan and save it after processing the
page to resume after a disconnect.

Use `findingId` to follow an item through review. A `reviewed` update
introduces a finding, `updated` carries its revised assessment,
`withdrawn` removes it from the current view, and `finalized` gives the
version in the completed result. A finding can first appear at finalization.
An accepted identity correction withdraws the prior identity and introduces
the corrected one. Omitting a finding from a Standard or Diff checkpoint alone
does not withdraw it.
For an `updated` event, `changedFields` names the revised fields, including
changes to evidence outside the event's abbreviated preview.
Deferred leads and candidates awaiting custom validation stay out of the
reviewed feed. A stopped scan can contain reviewed updates without a final
verdict. If a rejection receipt is unavailable when results are saved,
Standard and Diff can restore a withdrawn finding. This produces a
`finalized` update on completion or a `reviewed` update when retaining
stopped results. Check the scan status and read the feed again after
recovery.

## Recover an interrupted task

If chat disconnects during a Deep Scan, the scan can keep running. The last
saved review counts can be stale. In the original conversation, ask Codex to
continue the same scan by ID and wait for the report. If a scan reports an
error, keep its ID, output directory, and error message.

For terminal scans, use the scan ID to inspect the same run in each command:

```bash
cs scans show SCAN_ID
cs scans logs SCAN_ID
```

Without an ID, `scans show` selects the latest completed scan, while `scans logs`
selects the most recently started scan of any status. An interrupted Standard or Deep Scan still marked
`running` can use `cs scans resume SCAN_ID` with its original checkout, output,
session, and state directory. Completed, failed, and canceled scans need a new
attempt with `cs scans rerun SCAN_ID`. A rerun uses the current checkout and may
need the original custom prompt files supplied again. See
[resume requirements](../sdk/typescript/docs/cli.md#resuming-an-interrupted-scan)
and [runtime troubleshooting](../sdk/typescript/docs/cli.md#troubleshooting).
