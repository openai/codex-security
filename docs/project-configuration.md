# Project configuration

Save reusable scan and validation settings in a UTF-8 YAML or JSON file. The CLI and SDK
reject invalid UTF-8 and duplicate JSON keys before applying settings.
Select the file with `-c FILE`
(or `--config FILE`) on `scan`, `bulk-scan`, `scan-components`, `validate`, `review-events`, or `info`.
Scan commands take their own target arguments. `info` needs no target.

**Choose a file you trust.** Native Codex settings in the file can start MCP
servers and select where model requests go. In CI, keep the configuration in an
operator-controlled location outside the checkout being scanned.

## Configure your first scan

From your project root, run `codex-security init` to create `codex-security.yaml`.
To choose a different name, pass a path ending in `.yaml`, `.yml`, or `.json`.
The command refuses to overwrite an existing file.

For example, these settings scan `src`, exclude `src/examples`, and fail the
command if a finding meets the `high` severity threshold:

```yaml
scan:
  scope:
    paths: [src]
  exclude_paths: [src/examples]
policy:
  fail_on_severity: high
```

Add context with `scan.knowledge_base`, using files or directories relative to
the configuration file, for example `[SECURITY.md, docs/architecture.md]`. The
paths must exist; otherwise, omit the setting.

Exclude files or directories with a setting such as
`scan.exclude_paths: [examples/]`. Omit `scope` to scan the rest of the repository.
Exclusions are literal paths relative to each scanned repository and take precedence
over inclusions. The agent can still read excluded files as context for in-scope
code, but findings located only in excluded paths are filtered from the results.
Repeat `--exclude-path PATH` on `scan` to replace the configured list for one run.

For new local repository and path scans, the saved scope also records the
spelling on disk when the filesystem treats two names as the same entry.
If `alias` links to `src`, selecting `--path alias --exclude-path alias/skip`
also saves `src/skip` as an exclusion. Selecting `--path src` directly with
that same exclusion leaves `src/skip` in scope. Hosted and resumed scans use
their registered exclusions without expanding aliases.

```sh
# Inspect the settings and where each one came from.
codex-security info -c codex-security.yaml --json

# Check the target, paths, and settings locally.
codex-security scan . -c codex-security.yaml --dry-run --json
```

`init` prints a preview command for the file it created (in PowerShell syntax on
Windows). If the package is installed in the project, the starter file also
includes an editor schema hint. A global installation creates an empty mapping
that you can replace with your settings. The CLI validates the file against its
bundled schema in either case.

Check that the preview shows your intended repository and scope. To start the
scan with those settings, keep the same file selection:

```sh
codex-security scan . -c codex-security.yaml
```

To avoid passing `-c` each time, set `CODEX_SECURITY_PROJECT_CONFIG`.
An explicit `-c` takes precedence. Without either, the CLI uses its defaults
even if the current directory contains a project file. SDK `run()` calls and
saved reruns do not discover files or read this environment variable.

All settings are optional; `{}` uses the defaults. You do not need a `version`
field. Unknown wrapper keys and invalid types are errors, and `null` does not reset
a wrapper setting. Project-file keys use `snake_case`; keys inside `codex` keep
their native spelling.

Values are literal. The loader does not evaluate JavaScript, interpolate
environment variables, include remote files, or merge multiple files. YAML
anchors are supported, subject to the parser's guard against excessive nested
alias expansion.

With bundled Codex, OpenAI scans request Daybreak Blue when the model advertises
it for the scan credentials. Set `scan.cyber_access_program` to request a
specific program. It takes precedence over the native `codex.daybreak` toggle. See
[Cyber access programs](../sdk/typescript/docs/cli.md#select-a-cyber-access-program).

### Try the checked-in examples

The [YAML](examples/codex-security.yaml) and [JSON](examples/codex-security.json)
examples both select this repository's `sdk/typescript/src` directory. From
the root of the Codex Security checkout with the CLI installed, run:

```sh
codex-security scan . -c docs/examples/codex-security.yaml --dry-run --json
```

To reuse either example in your own project, change `scan.scope.paths` to a
directory in the repository you will scan. Both editor schema hints point to
the schema in this checkout. For a copy at your project root with
`@openai/codex-security` installed locally, change the hint to
`./node_modules/@openai/codex-security/schemas/project-config.schema.json`.
You can also omit the hint. The CLI validates the file using its bundled schema.

### Configure validation

Run [`cs validate`](../sdk/typescript/docs/validation.md) with `-c project.yaml`
to reuse settings for findings, CVEs and packages. Put these settings in the
top-level `validation` section.

- [`validation.scope`](../sdk/typescript/docs/validation.md#limit-the-search)
  sets the callers to investigate and the paths to skip during discovery.
- [`validation.analyzers`](../sdk/typescript/docs/validation.md#run-only-the-stacks-analyzer)
  selects the repository and stacks analyzers. First-party findings require
  `repository`. Resolve `stacks.input` relative to the project file.
- [`validation.evidence_sources`](../sdk/typescript/docs/validation.md#connect-evidence-sources)
  selects MCP servers for dependency investigations.

To migrate an existing file, rename the top-level `exploitability` key to
`validation` and keep its contents. Investigations still accept the old key
and print a deprecation warning on stderr. A file cannot contain both keys.

Leave [`scan.validation`](validation-providers.md#choose-the-destination) in
place. It configures providers for `scan --validate` and `validate --scan`.

## Standard scans and change reviews in the plugin

Select the project file explicitly in setup or when asking Codex to start a scan.
The tool input is `projectConfigPath`. These modes accept only `scan.validation`
and optional `scan.mode: standard`. Unsupported settings such as path exclusions
fail before analysis.

Setup shows the provider in `setup.validationProvider`. Saving setup or starting
a scan records the selection. If you share local validation text and select a
file again when [rejoining a scan](validation-providers.md#start-a-scan), it
must confirm the same permission and destination.

## Desktop and conversational Deep Scans

Deep Scan setup accepts an explicitly selected `.yaml`, `.yml`, or `.json` project
file using the same format. For example:

```yaml
scan:
  mode: deep
  max_time_minutes: 30
  deep:
    workers: 2
    subagents_per_worker: 1
    stop_after_no_new: 2
    max_discovery_runs: 4
```

Include the path to the file when asking Codex to start a Deep Scan. To check
what will run, ask for the effective worker count, subagents per worker, stop
conditions, review cap, and discovery time limit. The plugin returns each value
and its source in `setup.deepScanConfig` from `inspect_codex_security_setup`.
Both setup and `start_codex_security_deep_scan` accept `projectConfigPath`.
For a file under your home directory, `~/security/scan.yaml` and
`~\security\scan.yaml` both select the same file. On POSIX, use the `~/`
spelling when the filename itself contains a backslash.

Explicit project settings override per-user `[deep_scan]` settings, which override
built-in defaults. The per-user file remains
`$CODEX_HOME/codex-security/config.toml`, or the existing
`CODEX_SECURITY_DEEP_SCAN_CONFIG_PATH` selection. Selecting a project file does
not change that per-user file or unrelated scans. The plugin does not discover or
activate repository configuration automatically.

Plugin scans support AWS Continuum after sealing. Explicitly select a project
file with `scan.validation.provider: continuum` to enable it.

This integration supports `scan.mode: deep`, `scan.max_time_minutes`,
`scan.validation`, and all `scan.deep` fields listed below. Other configured fields, including `codex`,
`auth`, scope, context files, cost limits, output, and exit policy, are rejected
with their names before model work starts. Use CLI/SDK configuration for those
settings. If both minute and hour limits are present, they must agree.

Saving setup records the effective settings and their sources. Headless scans
record them when first started. Reconnecting or resuming with the returned scan
ID uses that snapshot even if the selected file or global defaults change.
The time limit bounds discovery; scans may stop sooner after novelty or review
limits, and aggregation and reporting can continue afterward.

Once worker setup finds a readable local session, Deep Scan monitors the turn
that started or explicitly resumed the scan. A confirmed policy refusal stops
workers and preserves the diagnostic and accepted work. Joining or detaching
an MCP caller leaves the scan running.

### Worker speed

At scan creation, Deep Scan saves the launching turn’s speed if the host
supplies it. Discovery workers and finding comparisons use the saved speed
across resumes. A saved Default overrides a faster tier in the worker’s Codex
config.

When the host omits the speed, workers use their effective Codex config.
For Default across resumes, keep `service_tier = "default"` in that config
for the duration of the scan. Other scans using the config inherit that setting.
The usual config file is `$CODEX_HOME/config.toml`, or `~/.codex/config.toml`
when `$CODEX_HOME` is unset.

## Settings

| Field                             | Meaning                                                                              | Default                            |
| --------------------------------- | ------------------------------------------------------------------------------------ | ---------------------------------- |
| `auth`                            | Credential source: `auto`, `chatgpt`, or `api-key`; never a credential value         | `auto`                             |
| `scan.mode`                       | `standard` or `deep`                                                                 | `standard`                         |
| `scan.inputs`                     | SARIF paths or `dependencies` for a local Standard scan                              | Empty list                         |
| `scan.lead_workers`               | Maximum concurrent Leads reviewers, including the coordinator                        | `1` with inputs                    |
| `scan.on_lead_resolution_failure` | Missing local source for a matched dependency. Use `warn` or `fail`.                 | `warn` with `dependencies`         |
| `scan.max_time_minutes`           | Advisory Standard investigation allowance; enforced Deep discovery limit, in minutes | Unset in Standard; 5760 in Deep    |
| `scan.cyber_access_program`       | Experimental OpenAI program: `standard`, `daybreak_blue`, or `daybreak_red`          | Blue when bundled Codex offers it  |
| `scan.scope`                      | Exactly one of `paths: [src]`, `diff: {base: HEAD}`, or `working_tree: {}`           | Whole repository                   |
| `scan.exclude_paths`              | Literal repository-relative files or directories to exclude                          | Empty list                         |
| `scan.knowledge_base`             | Context files or directories                                                         | Empty list                         |
| `scan.instructions_file`          | Additional scan instructions, including [credential reporting][credentials]          | Unset                              |
| `scan.validation_file`            | Custom validation instructions; incompatible with active deep mode                   | Built-in validation                |
| `scan.validation.provider`        | Default for `validate --scan` and `scan --validate`                                  | None                               |
| `scan.owner_suggestions`          | Generate an owner-suggestions report after a committed Git scan                      | `false`                            |
| `scan.deep`                       | Deep discovery settings shown below                                                  | Existing deep defaults             |
| `validation`                      | [Scope, analyzers and evidence sources for validation](#configure-validation)        | Automatic analyzer selection       |
| `codex`                           | Native Codex settings and profiles                                                   | Existing isolated configuration    |
| `limits.max_cost_usd_per_scan`    | Estimated USD limit for one scan attempt                                             | No limit                           |
| `policy.fail_on_severity`         | Exit threshold: `critical`, `high`, `medium`, or `low`                               | Report-only                        |
| `output.directory`                | Artifact directory outside the scanned Git worktree                                  | Existing private artifact location |

[credentials]: ../sdk/typescript/docs/cli.md#checked-in-credentials

See [owner suggestions](../sdk/typescript/docs/cli.md#scan-options-and-output) for
supported scan types, cost-limit behavior, and the saved report.

`review-events` reads the `review_events` section of the selected file.
`screen_with_decisions` enables the optional first pass and defaults to `false`.
Enabling it requires an OpenAI API key in the `OPENAI_API_KEY` environment
variable, even if you are already signed in to Codex with ChatGPT.
`decisions_cutoff` accepts a confidence from 0 to 1 and defaults to 0.95.
The corresponding CLI flags are `--screen-with-decisions` and `--decisions-cutoff`.
`loadProjectConfig()` exposes both values as `reviewEvents.screenWithDecisions` and
`reviewEvents.decisionsCutoff` when the section is present.

For live review, set `review_events.batch_size` (default 10 input records) and
`review_events.max_wait_seconds` (default 600 seconds). The first threshold
reached flushes the pending window. CLI options `--batch-size` and
`--max-wait-seconds` override the file with `review-events --live`. SDK callers
receive `batchSize` and `maxWaitSeconds` in the same `reviewEvents` object.

To reuse [SARIF reports](../sdk/typescript/docs/lead-scans.md) or enable
[dependency review](../sdk/typescript/docs/dependency-scans.md) in local
Standard scans, set `scan.inputs` in a trusted project file. The `dependencies`
entry corresponds to `--include-dependencies` on the command line. Codex
checks [installed and locked versions](../sdk/typescript/docs/cli.md#match-dependency-advisories)
against OSV. Setup counts toward the cost limit. The scanner never downloads
or installs packages.

```yaml
scan:
  inputs: [dependencies, ../results.sarif]
  lead_workers: 2
  on_lead_resolution_failure: fail
```

With only SARIF paths in `inputs`, the reviewer investigates those results
without running general discovery or building a threat model. Including
`dependencies` runs the [Leads team](../sdk/typescript/docs/cli.md#size-the-leads-team)
alongside Standard. The default of `1` lets
the coordinator review alerts alone. The example allows one more reviewer
to work alongside it across all inputs. To override `lead_workers`, use
`--dependency-workers` when dependency review is enabled or
`--lead-workers` when passing `--leads` on the command line. Remove `inputs`,
`lead_workers` and `on_lead_resolution_failure` to return to plain Standard.

By default, `warn` skips unreadable lockfiles and matches without readable
source. Choose `fail` to stop before Standard discovery in either case. Both
policies stop on OSV archive failures or invalid SARIF. Omit this setting
for SARIF-only scans.

To look up a matched version in an external directory, pass
[`--dependency-source`](../sdk/typescript/docs/cli.md#prepare-local-source)
on the command line or set `dependencySources` in the SDK. Project files
cannot grant access to these directories.

Paths in `scan.inputs` resolve relative to the project file. Use
`./dependencies` for a SARIF file literally named `dependencies`.
On the command line, `--leads` always takes a file path relative to the
current working directory or an absolute path.

The two sources can be changed independently. With the example above,
`--include-dependencies=false` keeps only `../results.sarif` and drops the
dependency policy. Passing `--leads other.sarif` replaces the configured
SARIF list and keeps dependency review enabled. To add dependency review
to a SARIF-only project, pass `--include-dependencies`. Use
`--dry-run --json` to inspect the selected inputs.

Patching, PR creation, publication, post-scan prompt files, and machine-specific
plugin selection remain explicit CLI/SDK inputs.

### Validation provider settings

Configure [one or both providers](validation-providers.md#choose-the-destination).
On `validate --scan`, `--provider` overrides the optional default.
On `scan`, `--provider` selects inference and `--validate=continuum` selects
validation. Bare `--validate` uses Codex if `scan.validation` is absent.

- [Tenzai settings](tenzai-validation.md#choose-a-target) live under
  `scan.validation.tenzai`. Paid Tests always require `-c FILE` and open IDs.
- `scan.validation.continuum` uses these runtime defaults. Omitting IDs
  submits all open findings to Continuum.

| Key                        | Meaning                                                | Default                                           |
| -------------------------- | ------------------------------------------------------ | ------------------------------------------------- |
| `environment_id`           | Continuum environment containing the matching source   | Required                                          |
| `include_local_validation` | Send the full local validation method and summary      | `false`                                           |
| `aws_region`               | AWS Region for provider calls                          | AWS CLI Region settings                           |
| `aws_profile`              | Named AWS credential profile                           | AWS CLI credential chain                          |
| `wait_minutes`             | Shared polling deadline; positive, at most 240 minutes | 45                                                |
| `console_base_url`         | Continuum console root used to construct issue links   | `https://REGION.console.aws.amazon.com/continuum` |

Issue links use the Region from the AWS issue ARN. By default, local validation
text stays on the host. Set `include_local_validation: true` (SDK
`includeLocalValidation` on `ContinuumValidationProvider`) to append
`validation.method` and `validation.summary` to each finding's description.
AWS stores the text verbatim, including any secrets.
[Review the full export](validation-providers.md#review-a-saved-scan-before-sending)
before sending it.

Changing this setting can create a new AWS finding. Private host state
retains submitted text until acknowledgment. Codex rejects descriptions over
[65,536 characters](https://docs.aws.amazon.com/continuum/latest/APIReference/API_FindingVulnerability.html)
or documents over [256 KiB](https://docs.aws.amazon.com/continuum/latest/APIReference/API_CreateCodeFinding.html)
before saving a request.

## SDK and CLI contract

The SDK's `ScanSettings` type is shared by `ScanOptions`, CLI resolution, and
project-file resolution. Project files and typed `ProjectConfigInput` objects
use `snake_case`; SDK options keep `camelCase`, and CLI flags keep `kebab-case`.
The resolver maps file keys to the existing SDK options:

| Project file                              | SDK option                            | CLI flag                                             |
| ----------------------------------------- | ------------------------------------- | ---------------------------------------------------- |
| `auth`                                    | `auth`                                | `--auth`                                             |
| `scan.mode`                               | `mode`                                | `--mode`                                             |
| `scan.cyber_access_program`               | `cyberAccessProgram`                  | `--cyber-access-program` (`scan`, `scan-components`) |
| `scan.scope.paths`                        | `target: ["src"]`                     | `--path`                                             |
| `scan.scope.diff`                         | `target: DiffTarget.refs(...)`        | `--diff`, `--head`                                   |
| `scan.scope.working_tree`                 | `target: DiffTarget.workingTree(...)` | `--working-tree`, `--base`                           |
| `scan.exclude_paths`                      | `excludePaths`                        | `--exclude-path`                                     |
| `scan.inputs`                             | `leadSources`                         | `--include-dependencies`, `--leads`                  |
| `scan.lead_workers`                       | `leadWorkers`                         | `--dependency-workers`, `--lead-workers`             |
| `scan.on_lead_resolution_failure`         | `onLeadResolutionFailure`             | `--on-lead-resolution-failure`                       |
| `scan.knowledge_base`                     | `knowledgeBasePaths`                  | `--knowledge-base`                                   |
| `scan.instructions_file`                  | `scanPromptFile`                      | `--scan-prompt-file`                                 |
| `scan.validation_file`                    | `validationPromptFile`                | `--validation-prompt-file`                           |
| `scan.validation`                         | `validationProvider`                  | `scan --validate=NAME` or `validate --provider NAME` |
| `scan.owner_suggestions`                  | `ownerSuggestions`                    | `--owner-suggestions`                                |
| `scan.deep.workers`                       | `workers`                             | `--workers`                                          |
| `scan.deep.subagents_per_worker`          | `subagents`                           | `--subagents`                                        |
| `scan.deep.stop_after_no_new`             | `stopAfterNoNew`                      | `--stop-after-no-new`                                |
| `scan.deep.stop_after_consecutive_errors` | `stopAfterConsecutiveErrors`          | No flag                                              |
| `scan.deep.max_discovery_runs`            | `maxDiscoveryRuns`                    | `--max-discovery-runs`                               |
| `scan.deep.max_time_hours`                | `maxTimeHours`                        | Legacy `--max-time-hours` (hours)                    |
| `scan.max_time_minutes`                   | `maxTimeMinutes`                      | `--max-time` (minutes, preferred)                    |
| `limits.max_cost_usd_per_scan`            | `maxCostUsd`                          | `--max-cost`                                         |
| `policy.fail_on_severity`                 | `failureSeverity`                     | `--fail-on-severity`                                 |
| `output.directory`                        | `outputDir`                           | `--output-dir`                                       |
| `codex`                                   | Constructor `codexOverrides`          | `--codex`, model/provider flags                      |

Use an explicit file with `loadProjectConfig()`:

```ts
import { CodexSecurity, loadProjectConfig } from "@openai/codex-security";

const { config, options } = await loadProjectConfig("codex-security.yaml");
await using security = new CodexSecurity(config);
const result = await security.run(process.cwd(), options);
if (
  options.failureSeverity !== undefined &&
  result.hasFindingsAtOrAbove(options.failureSeverity)
) {
  process.exitCode = 1;
}
```

For configuration already in memory, pass the same structured object to
`resolveProjectConfig()`:

```ts
import {
  resolveProjectConfig,
  type ProjectConfigInput,
} from "@openai/codex-security";

const input = {
  scan: { mode: "deep", scope: { paths: ["src"] } },
  limits: { max_cost_usd_per_scan: 5 },
} satisfies ProjectConfigInput;
const { config, options } = resolveProjectConfig(input, process.cwd());
```

Both helpers return constructor `config`, scan `options`, and an immutable
`sources` map. `loadProjectConfig()` also returns the selected path and setting
sources in `projectConfig.path` and `projectConfig.sources`.

The optional directory argument defaults to the current directory.
`loadProjectConfig()` uses it to locate the file, then resolves context, prompt,
and output paths from the file's directory. On POSIX, `link/../scan.yaml`
selects the file in the parent of the directory that `link` points to.
`resolveProjectConfig()` resolves paths in the supplied object from the
directory argument.

Neither helper reads prompt contents or starts a runtime. Resolved context,
prompt, and output paths use the SDK's `AbsolutePath` type; scope paths remain
relative to the selected repository.

Use `security.preflight(repository, options)` for the same local checks as CLI
`--dry-run`, including active-mode compatibility and remaining legacy deep
defaults. To override a resolved value or attach a callback, pass
`{ ...options, maxCostUsd: 10, onProgress }` to `run()`.

SDK callers can use inline `scanPrompt`, `validationPrompt`, and `postScanPrompt`,
or the corresponding `*PromptFile` options. Inline text wins without reading the
matching file. Direct SDK file paths resolve from the current directory and use
the CLI's file protections. Post-scan instructions remain explicit
SDK/CLI options and are not part of project files.

`failureSeverity` records the policy in the scan recipe. The SDK does not throw or
set process status when the threshold is met; call `hasFindingsAtOrAbove()` and
choose the caller's response. The method uses the same ordering as the CLI and
does not filter findings. The CLI and project file accept four reportable levels;
SDK calls also accept `informational`. An unknown threshold throws,
including when the result has no findings.

## Overrides and paths

Settings apply in this order: built-in defaults, applicable legacy deep settings,
the project file, then explicitly supplied CLI values. Schema defaults are editor
hints; parsing does not insert them. Lists are replaced, not concatenated.

| Path                                                    | Relative to                    |
| ------------------------------------------------------- | ------------------------------ |
| Repository positional argument                          | Invocation directory           |
| File `scan.scope.paths` and CLI `--path`                | Selected repository            |
| File `scan.exclude_paths` and CLI `--exclude-path`      | Selected repository            |
| File context, instruction, validation, and output paths | Configuration file's directory |
| CLI context, prompt, and output paths                   | Invocation directory           |
| Native values under `codex`                             | Existing native Codex rules    |

Scope paths follow `scan --path`: the same config can select `src` in each target
repository. Context, instruction, validation, and output paths belong to the config
file and therefore stay anchored to its directory when the invocation moves.

For example, `--knowledge-base context.md` replaces the file's entire context list
and resolves from the invocation directory. Existing regular-file, protected-path,
credential, and outside-worktree output checks still apply.

A CLI scope selector replaces the file's scope variant: `--diff HEAD` discards
configured paths, and `--path src` discards a configured diff. `--head` can refine a
file diff; `--base` can refine a file working-tree scope. Contradictory explicit
selectors fail. `--no-working-tree` disables a configured working-tree scope but
does not clear a path or committed-diff scope.

Committed-diff scans require a clean, nonsparse checkout, including no untracked
files, and the selected head must be the checked-out commit. Working-tree scans
include staged, unstaged, and untracked changes. Both diff scopes allow `--exclude-path` and
`scan.exclude_paths`. Neither supports `--path` or deep mode. Output directories
must be new or empty and outside the enclosing Git worktree. `--archive-existing` can archive a directory selected
through `output.directory` as well as `--output-dir`.

There is no general CLI reset for configured context, policy, cost limit, or scope.
Edit the file, select another file, or omit `-c` and unset
`CODEX_SECURITY_PROJECT_CONFIG`. An empty context list is valid.

Native Codex objects merge according to Codex configuration rules. Repeating a
native assignment on the CLI is an error, but overriding a value from the project
file is valid. A selected native profile can override root model and effort
values, including values supplied by convenience flags.
`--provider openai` explicitly selects OpenAI. Omit `--provider` to keep the
configured provider. When project or CLI settings select an external provider,
supply a model. Providers selected only in a native Codex profile file can
inherit the scan default.

When the CLI selects OpenRouter or Fireworks, configure the preset's endpoint,
headers, query parameters, and authentication in a native Codex profile or with
`--codex`. The CLI rejects these fields in the project's root provider table and
selected profile. Other project settings, such as retry limits, still apply.

## Deep settings and limits

```yaml
scan:
  mode: deep
  max_time_minutes: 5760
  deep:
    workers: 4
    subagents_per_worker: 3
    stop_after_no_new: 4
    stop_after_consecutive_errors: 3
    max_discovery_runs: 40
limits:
  max_cost_usd_per_scan: 10
```

The deep settings above are the defaults shared with the plugin. The $10
cost limit is an example. Legacy per-user `[deep_scan]` TOML is still supported,
including `workers = "auto"`. Project-file and CLI values override individual
settings. The SDK resolves all six effective values before preparing the runtime
and saves them in new scan recipes. If the runtime shares the user's TOML file,
only explicit overrides are written back. Isolated runtime files receive a
complete snapshot.

A valid `scan.deep` block is inactive in standard mode. Deep CLI options require
deep mode. Diff scans and custom validation prompts (`scan.validation_file`)
require standard mode. Worker and run counts must be within their allowed
ranges. Zero subagents is valid, and discovery time cannot exceed 96 hours.
`stop_after_no_new` counts consecutive discovery runs without new findings and
resets when new findings appear.
`max_discovery_runs` includes failures. On resume, runs interrupted by
coordinator shutdown no longer count toward the limit.

`stop_after_consecutive_errors` (default 3) limits consecutive failed workers
and consecutive failed draft submissions within each attempt. At the submission
limit, the host stops the worker and checks for a complete draft. If another
attempt is needed and available, a confirmed input validation error triggers
an immediate correction. Storage and transport failures use the usual retry
delay.

`scan.max_time_minutes` accepts positive fractional minutes: an optional advisory
allowance in Standard, or the enforced discovery limit in Deep (default and
maximum: 5760 minutes). See [investigation time](../sdk/typescript/docs/cli.md#set-investigation-time)
for lifecycle semantics. `scan.deep.max_time_hours` and legacy TOML
`deep_scan.max_time_hours` remain deprecated Deep-only aliases.

Explicit CLI values override project values across units; project values override
legacy TOML. Only the winning source's duration is used: conflicting minute/hour
aliases there are errors, while equivalent durations are accepted.

`max_cost_usd_per_scan` works like `--max-cost`: it limits the estimated cost of
one scan attempt, though work already in progress may exceed it. It does not cover
a whole batch or follow-up actions, and there is no default cost limit. A scan
with a cost limit cannot also run `--patch` or `--validate`; patch or validate
selected findings separately from the saved scan. `fail_on_severity` changes the
exit status without filtering saved findings.

## Batch and component scans

```sh
codex-security bulk-scan repositories.csv -c codex-security.yaml --output-dir ../batch-results
codex-security scan-components . --component src -c codex-security.yaml --output-dir ../component-results
```

`output.directory` can supply the batch output directory; `--output-dir` overrides
it. In the interactive bulk wizard, it supplies the proposed output directory.
Both commands use the same config precedence, path anchoring, native settings,
context, prompts, per-attempt cost and investigation limits, and severity policy
as `scan`. The investigation allowance applies independently to each scan, not
planning, result matching, or total campaign time.

Use `--max-total-cost USD` for a whole invocation. It divides the estimate among
explicit components or pending repository attempts, including retries. A tighter
configured per-scan limit still applies. The total limit skips model-based matching
and owner suggestions, including when `scan.owner_suggestions` is enabled. See the [component scan](../sdk/typescript/docs/cli.md#scan-project-components)
and [bulk scan](../sdk/typescript/docs/cli.md#bulk-scans) guides for planning and recovery behavior.

A bulk CSV row's mode and scope override the file's defaults for that repository.
Bulk checkouts are clean, shallow snapshots, so bulk scans accept repository or
path scopes. A configured diff or working-tree scope is rejected before work
starts unless every affected row supplies its own CSV path scope. Deep settings
apply only to deep rows. Component plans select each component's
scope, overriding `scan.scope`; `scan.mode` selects standard or deep component
scans. Batch `--workers` controls concurrent repositories or components, while
`scan.deep.workers` controls discovery workers within each deep scan.

The severity policy returns exit `1` without discarding completed results or
retrying a scan just because it found issues. Execution failures take precedence
with exit `2`. Bulk resume retains the saved policy outcome and checks
that the selected scan configuration still matches the campaign.

## Dry run and editor support

`info [-c FILE] --json` reports resolved settings, effective model details, and
setting sources without a scan target. It reads the selected project file and
shows defaults when no file is selected. In deep mode it also resolves legacy
TOML. It checks the same provider and model requirements as `scan` without
reading prompt files, checking credentials, or starting the runtime.

`scan ... --dry-run --json` checks local inputs without starting Codex, verifying
credentials, or establishing model availability. Removing `--dry-run` starts a
scan and may incur model charges. Deep preflight shows all six effective settings
and `deepScanSources`, including when no project file was selected; invalid
applicable legacy settings now fail before runtime startup.

With `-c`, the output also includes `projectConfig.path`, per-setting sources,
selected instruction/validation file paths, and the finding policy. Native sources
identify which layer supplied a key; profile selection still determines the
effective model and effort. Raw native configuration and credentials are not dumped.
Source paths use the project-file spelling, such as
`scan.deep.stop_after_no_new`; existing output properties such as `deepScanSources`
keep their names.
The source map includes all wrapper settings, including unset values attributed
to `default`; resolving preflight sources does not mutate previously returned maps.

For the project’s Cyber access program, check
`configuration.settings.cyberAccessProgram` in `info -c FILE --json`.
In `scan . -c FILE --dry-run --json`, `cyberAccessProgram` shows the explicit
choice, with `--cyber-access-program` taking precedence. Check
`projectConfig.sources["scan.cyber_access_program"]` for `cli`, `project`, or
`default`. Neither command verifies access or discovers programs.

Help, version, and command schema output do not load project files. Missing,
malformed, or invalid selected files exit `2`. Scan exit codes remain `0` for
completion without a policy failure, `1` for the finding threshold, and `2` for
execution or required-output failures. Signal cancellation retains `130` for
`SIGINT` and `143` for `SIGTERM`.

The generated [project schema](../sdk/typescript/schemas/project-config.schema.json)
is self-contained Draft-07 and ships in the npm package. A project-root YAML file
can use:

```yaml
# yaml-language-server: $schema=./node_modules/@openai/codex-security/schemas/project-config.schema.json
{}
```

JSON files can use a root `$schema` string with the same relative path. The CLI
uses its bundled schema and never fetches the hint. Validation does not coerce
values, insert defaults, or discard unknown wrapper keys. Completion inside
`codex` covers common model/provider fields; other native JSON settings retain
existing checks. CLI `scan --schema --json` and result artifact schemas remain
separate contracts.

### Deep Scan sandbox qualification

Neither a CLI dry run nor SDK `preflight()` verifies the Deep Scan worker's
sandbox. These checks do not start a worker, export its generated policy, or run
a command under that policy. They cannot establish filesystem, credential-store,
or network isolation. See the [security policy](../SECURITY.md) for the limits of
read-only worker execution and inherited tools.

## Saved reruns

New recipes retain resolved native configuration, scope, auth choice, finding
policy, cost limit, context paths, and all active deep settings. A rerun uses
that saved configuration instead of loading the project file again. Complete
saved deep settings do not use the current legacy file; older partial recipes
still use applicable defaults for missing values.

A rerun reads the current checkout and context files. When you supply custom
scan instructions, new recipes record that a rerun needs them again. Supply
a nonempty replacement with `scans rerun [SCAN_ID] --scan-prompt-file FILE`.
The path resolves from the invocation directory. If the original scan used a
custom validation prompt, supply it again with
`scans rerun --validation-prompt-file FILE`.

`scans resume SCAN_ID` and eligible `bulk-scan --recover` attempts continue the
original session with its saved instructions, authentication choice, and deep
settings. They do not reload the project file or require replacement instructions.
Bulk recovery still checks the selected configuration against the campaign manifest
and applies its severity policy to recovered findings.

Workflow identity records explicitly requested deep settings, not ambient values
or shipped defaults, so changing those defaults does not prevent resumption.
Changing the explicit request still requires a different workflow ID.
