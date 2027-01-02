# Codex Security SDK guide

Codex Security can find, validate, and fix vulnerabilities through TypeScript or
the command line. The package includes the Codex runtime,
security plugin, and TypeScript declarations, and uses ES modules.

- Scan repositories, selected paths, or Git changes. Deep scans repeat Standard
  scans of the selected scope and merge their findings after each batch.
- Validate findings, generate patches, and verify existing fixes.
- Draft security policies and save threat models.
- Review saved findings, identify duplicates, classify severity, and suggest owners.
- Import GitHub code scanning alerts, export SARIF, JSON, CSV, or HTML, and publish
  findings to Linear or a findings service.
- Import saved scanner reports locally or publish them to Codex Security Cloud.
  See the [scanner import guides](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/README.md) for supported vendors and formats.
- Automate scans across repositories and project components.

The [CLI reference](cli.md), [findings guide](findings-service.md), and
[online documentation](https://learn.chatgpt.com/docs/security) include more examples.

For releases published under both names, `@openai/daybreak` provides the
same SDK exports, including `CodexSecurity`, `/server` and the schema paths.
Existing `@openai/codex-security` imports remain supported. To switch, use
the matching version, change your dependency and imports together, update
local schema references and regenerate the lockfile. Use one package name
across libraries that exchange SDK instances or check errors with `instanceof`.
Each installation has its own class identities.

Before version `1.0.0`, minor releases may change the public API.

## Install

Supported runtimes:

- Node.js 22.x (22.22.2 or later), 24.x (24.15.0 or later), or 26.x on macOS, Linux, or Windows.
- The [bundled plugin](../README.md#install) uses the Node.js SQLite module for saved scans.

Compressed Codex session logs (`.jsonl.zst`) are readable on all supported Node.js
versions. The bundled streaming decoder reads concatenated frames and reports
truncated streams as collection errors.

### Install the CLI

Install the CLI globally:

```bash
npm install --global @openai/codex-security
cs --version
```

Continue with the [CLI walkthrough](#cli). You can use the full command
`codex-security` if `cs` names another tool on your PATH. If installation
fails with `EEXIST`, use `npx @openai/codex-security` in place of `cs`.

### Install the TypeScript SDK

Install the package locally in your TypeScript project:

```bash
npm install @openai/codex-security
```

## Authentication

Sign in with ChatGPT:

```bash
cs login
```

If you installed only the SDK locally, sign in from your project directory:

```bash
npx @openai/codex-security login
```

In the CLI examples, replace `cs` with `npx @openai/codex-security`
when using a local SDK installation, including the API-key login example below.

For CI, set `OPENAI_API_KEY` or `CODEX_API_KEY` in the scan process's environment.
These keys apply to the current command without replacing your saved login.
To save an API key instead, pass it on stdin:

```bash
printenv OPENAI_API_KEY | cs login --with-api-key
```

SDK calls accept `auth: "auto" | "chatgpt" | "api-key"`. The default, `"auto"`,
prefers `OPENAI_API_KEY`, then `CODEX_API_KEY`, then stored credentials.
With the OpenAI provider, use `"chatgpt"` to ignore environment API keys.
The `openrouter` and `fireworks` presets use their provider key even with
`auth: "chatgpt"`, including when you override their endpoint or `env_key`.
The CLI uses the same `--auth` values and prompts in an interactive terminal
when both OpenAI credential types are available.

Some cybersecurity requests and protected findings require
[Trusted Access for Cyber](https://chatgpt.com/cyber) approval. See the
[authentication reference](cli.md#authentication) for providers, stored
credentials, and Cyber access program selection.

### Remote login with SSH forwarding

On a remote or headless machine, try `login --device-auth` if your workspace
allows it. Otherwise, open an SSH tunnel from your local machine:

```bash
ssh -L 1455:localhost:1455 user@remote-host
```

Run `cs login` in that SSH session, then open its sign-in
URL in your local browser. Keep SSH connected until login finishes.

### Amazon Bedrock

Bedrock scans use AWS credentials and model access. They do not require
`codex-security login` or an OpenAI API key. See the
[Bedrock guide](https://github.com/openai/codex-security/blob/main/docs/bedrock.md)
for setup, model selection, and verification.

## Run a scan from TypeScript

Scan a repository you own or have permission to assess:

```ts
import { CodexSecurity } from "@openai/codex-security";

const security = new CodexSecurity();

try {
  const result = await security.run("/path/to/repository");

  console.log(result.reportPath);
  console.log(result.findings.findings);

  if (result.hasFindingsAtOrAbove("high")) {
    process.exitCode = 1;
  }
} finally {
  await security.close();
}
```

Omitting `outputDir` saves results in the private Codex Security state directory.
To choose another location, use a new or empty directory outside the scanned
repository and its enclosing Git worktree. Existing output directories keep their
permissions; newly created directories are private to you by default.

### Read results

| Result                            | Contents                                                         |
| --------------------------------- | ---------------------------------------------------------------- |
| `findings.findings`               | Findings from this scan.                                         |
| `reportPath`                      | Path to the Markdown report.                                     |
| `review.excludedPaths`            | Additional paths the scan excluded.                              |
| `review.deferredCount`            | Deferred review items at publication, if recorded.               |
| `repositoryFindings`              | This scan's findings plus earlier open findings, when available. |
| `sarifPath`                       | SARIF export path, or `null`.                                    |
| `threatModel` / `threatModelPath` | Saved threat model and document path; either can be `null`.      |
| `cost`                            | Estimated model usage cost, or `null` when unavailable.          |

Use `result.manifest.scan.producer.instructionDigests` to compare the available
instruction bundles across native scans. The first digest identifies the plugin
at registration. A Deep Scan may include additional bundles for workers that
started later. Workers without measurements are skipped. Scans without a
registration measurement, imports and mock results omit the field. Identical digests do not prove that workers read the same files
or used the same settings or prompts.

Read `result.manifest.scan.status` and `result.manifest.scan.scope` alongside
`result.review.excludedPaths` to see the outcome, the requested scope and any
additional exclusions. A completed scan can report zero findings within that scope.

When constructing a `ScanResult`, explicit `mode` and `review` options take
precedence over manifest fields. Legacy coverage supplies either missing
value. If a value is still missing, construction raises a
`ContractValidationError`. Use `ScanResultJSON` for the return type of
`result.toJSON()`.

For legacy reports with a coverage file, `result.review.deferredCount` counts
open deferred items. It excludes resolved items. A missing count means the
number of deferred items is unknown.

If the run retained a draft or checkpoint, its `reviewState.deferred` lists
unfinished work and `reviewState.openQuestions` lists follow-up questions.
See [saved scan files](cli.md#understand-scan-scope-and-follow-up-work)
for the current and legacy layouts. Reports and logs can include source code,
vulnerability details and credentials. Review them before sharing.

Saved-history excerpts use scanned Git objects without fetching missing data.
Working-tree diff scans omit excerpts, as do historical scans whose source or
scope cannot be established. Unambiguous older scans remain readable. An omitted
excerpt does not remove the finding.

The SDK does not set your process's exit status. Use `hasFindingsAtOrAbove()`
as in the example to enforce a severity threshold.

### Scan options and output

Pass scan settings as the second argument to `run()`. These examples assume an
open `CodexSecurity` client named `security`; close it when finished.

```ts
const result = await security.run("/path/to/repository", {
  target: ["src", "tests"],
  excludePaths: ["src/examples"],
  knowledgeBasePaths: ["/path/to/architecture.md"],
  scanPrompt: "Focus on authentication and authorization.",
  outputDir: "/path/outside/repository/results",
  maxCostUsd: 5,
});
```

`excludePaths` takes literal repository-relative files or directories. A directory
excludes all descendants, and exclusions take precedence over `target`. The default
is no exclusions. Requested exclusions are recorded in `result.manifest.scan.scope.excludePaths`.

For new local repository and path scans, that list can include the spelling on
disk when names differ in case or Unicode normalization and identify the same
entry. It can also include paths reached through selected links. If `alias`
links to `src`, then `target: ["alias"]` with `excludePaths: ["alias/skip"]`
also excludes `src/skip`. With `target: ["src"]`, the same exclusion leaves
`src/skip` in scope. Hosted and resumed scans use their registered exclusions unchanged.

| Option                                      | Use                                                                            |
| ------------------------------------------- | ------------------------------------------------------------------------------ |
| `target`                                    | Whole repository (default), repository-relative paths, or a `DiffTarget`.      |
| `mode`                                      | `"standard"` (default) or `"deep"`. Deep scans support repositories and paths. |
| `chaining`                                  | Set to `false` to skip the review for vulnerability chains (default `true`).   |
| `leadSources`                               | Local Standard inputs. List SARIF 2.1.0 paths and/or `"dependencies"`.         |
| `dependencySources`                         | External directories to read for matching locked releases.                     |
| `leadWorkers`                               | Maximum concurrent Leads reviewers, including the coordinator (default `1`).   |
| `onLeadResolutionFailure`                   | Skip matches without readable source (`"warn"`, default) or stop (`"fail"`).   |
| `knowledgeBasePaths`                        | Supporting text, PDF, DOCX files, or directories.                              |
| `scanPrompt` / `scanPromptFile`             | Additional scan instructions. Inline text takes precedence.                    |
| `validationPrompt` / `validationPromptFile` | Custom validation instructions for standard scans.                             |
| `validationProvider`                        | Host-side provider configuration; pass it to `validate()` after `run()`.       |
| `postScanPrompt` / `postScanPromptFile`     | Follow-up instructions. Skipped on a known primary local Standard refusal.     |
| `ownerSuggestions`                          | Write optional owner suggestions after a committed scan (default: `false`).    |
| `outputDir`                                 | Results directory; omit to use the state directory.                            |
| `archiveExisting`                           | Move previous results aside before reusing `outputDir`.                        |
| `maxCostUsd`                                | Stop at an estimated model cost; see [cost limits](#progress-and-cost).        |
| `signal`                                    | An `AbortSignal` to cancel the scan.                                           |

Save scan, validation, and post-scan prompt files as UTF-8. Select external
files directly. Even when scanning a subdirectory, a directory link in an
enclosing checkout cannot supply a prompt file from outside that checkout.

The exported `ScanOptions` type describes all options and callbacks. For full
CLI behavior, see [scan options and output](cli.md#scan-options-and-output).

For local Standard scans, `preflight()` previews the alert sources,
reviewer limit and resolution policy offline. Only [SARIF files](lead-scans.md)
have `sha256` and `alerts` values. The entry `{ source: "dependencies" }`
means dependency checks are pending.

Include `"dependencies"` in `leadSources` to request the same checks as
`--include-dependencies` on the CLI. The SDK reads exact versions from
[installed packages and lockfiles](cli.md#match-dependency-advisories)
in the checkout and matches them against OSV. To search for
[local implementation files](cli.md#prepare-local-source) outside the
checkout, pass `dependencySources: ["../.venv"]` to grant read-only access
to a sibling virtual environment. Only versions matched from the checkout’s
lockfiles qualify.

Setup, both reviews and matching share `maxCostUsd`. The `maxTimeMinutes`
allowance starts after setup. The scanner downloads advisories and optional
[EPSS scores](cli.md#how-codex-prioritizes-dependencies). It
never downloads or installs packages.

After setup, `onDependencySources` reports distinct package versions.

| Field                 | Count                                                                  |
| --------------------- | ---------------------------------------------------------------------- |
| `installed`           | Installed or vendored in the checkout                                  |
| `locked` (optional)   | Additional versions from lockfiles                                     |
| `matched`             | Versions from either group that matched an advisory                    |
| `external` (optional) | Matched locked versions with package metadata in an external directory |
| `resolved`            | Matched versions with verified, readable implementation files          |

By default, `run()` warns once through `onWarning` and skips matches without
source. Set `onLeadResolutionFailure` to `"fail"` to stop before Standard
discovery if any match lacks source.

If comparisons are inconclusive, `onDependencySources` also provides
`inconclusive` and `inconclusiveExample`. The saved manifest records
coverage and completion in `scan.extensions.leadReview`.

With only SARIF paths in `leadSources`, the reviewer investigates the
supplied results and skips general discovery and threat modeling.
Including `"dependencies"` also runs Standard. The dependency review uses
Standard's first available threat model to prioritize packages on
security-critical paths. The [Leads team](cli.md#size-the-leads-team)
defaults to one reviewer. Set `leadWorkers: 2` for a coordinator and up to
one delegate.

```ts
import type { ScanOptions } from "@openai/codex-security";

const options: ScanOptions = {
  leadSources: ["dependencies", "../results.sarif"],
  leadWorkers: 2,
  onDependencySources: ({ installed, locked = 0, matched, resolved }) =>
    console.log(
      `${installed + locked} versions found, ${matched} matched, ${resolved} with local source`,
    ),
  onWarning: (message) => console.warn(message),
};
const plan = await security.preflight(".", options);
console.log(plan.leadSources, plan.leadWorkers, plan.onLeadResolutionFailure);
const result = await security.run(".", options);
```

Both policies stop on OSV archive failures or invalid SARIF. For a
SARIF-only scan, omit `"dependencies"`, `dependencySources` and
`onLeadResolutionFailure`.

In the [combined report](lead-scans.md#read-the-combined-report), new
findings have `provenance.lead`. A matching finding keeps the supporting
evidence and application ratings in `provenance.corroboratingLeads`.
Before any custom validation, the higher application rating applies.

Set `ownerSuggestions: true`, run `codex-security scan --owner-suggestions`, or
configure `scan.owner_suggestions: true` in the project file. A completed
committed Git scan then writes `owner-suggestions.json` using its finding IDs and
frozen revision. The report does not alter sealed findings or assign users.
Working-tree and directory snapshots are unsupported.

The scan gathers optional owner hints within its existing session and budget.
Report finalization applies CODEOWNERS and validates Git evidence without a new
model call, including when `maxCostUsd` is set. Missing hints abstain; invalid
hints produce per-finding errors. A report failure leaves the scan completed and
sets `result.ownerSuggestionsError`; success sets `result.ownerSuggestionsPath`.
For owner-only analysis, use `suggestOwners` or `suggest-owners`. Both use the
same evidence validation and report code.

### Use a validation provider

Pass `ValidationProviderSettings` to `run()`. Call `validate()` separately with
an explicit provider or a `ValidationProvider` implementation. Omit it for
source-only validation.

```ts
const repositoryPath = "/path/to/repository";
const validationProvider = {
  provider: "continuum",
  continuum: { environment_id: "example" },
};
const result = await security.run(repositoryPath, { validationProvider });
for (const finding of result.findings.findings) {
  const assessment = await security.validate({
    repositoryPath,
    finding,
    validationProvider,
  });
  console.log(assessment.report, assessment.record);
}
```

The SDK returns `ValidationProviderAssessment` in memory. The [CLI and plugin](https://github.com/openai/codex-security/blob/main/docs/validation-providers.md)
persist their assessments. [Tenzai runtime tests](https://github.com/openai/codex-security/blob/main/docs/tenzai-validation.md)
require explicit CLI selection. The SDK can [collect existing Test findings](#import-external-findings).

Check `disposition` before prioritizing. Failed and inconclusive runs are
deferred. For Continuum, check `record.resultScope` (finding or issue),
`verdict`, optional `terminalStatus` and `statusMessage` for discarded findings.
`issueFindingCount` and `providerSeverity` describe the AWS issue. Codex
severity is unchanged and `claimMatch` stays `unknown`. The `FINDING` basis
cites submitted text. Both provenance and record freshness can omit `validatedAt`.

Construct `ContinuumValidationProvider` with `ContinuumValidationOptions`.
Custom providers implement `validate()` and optionally `validateBatch()`.
Return a disposition, a nonblank report, and provider provenance for each finding.
When the finding has an `occurrenceId`, any supplied `record.itemId` must match it.
Return batch assessments in input order. The SDK passes copies of findings to
the provider and validates copies of its replies. Findings and replies,
including extension fields, must support `structuredClone()`. The context's
abort signal stays live. A malformed or uncopyable reply is deferred
individually. If any input cannot be copied, the SDK skips that provider call.
If a batch returns the wrong number of replies, the SDK defers the entire batch.
External registry discovery is unsupported. Other public types include
`ValidationProviderContext`, `ValidationProvenance`, `ValidationItemRecord`,
`ValidationBasis`, `ValidationResultScope` and `ValidationClaimMatch`.

### Scan a diff

```ts
import { DiffTarget } from "@openai/codex-security";

const result = await security.run("/path/to/repository", {
  target: DiffTarget.refs({ base: "origin/main" }),
});
```

`DiffTarget.refs()` compares the base with `HEAD` unless you supply `head`.
The checkout must be clean, complete, and at that head revision.
Use `DiffTarget.workingTree()` for staged, unstaged, and untracked changes relative to the base (default: `HEAD`).
Diff targets require standard mode.

### Configure the client

Set model and native Codex settings on the client:

```ts
const security = new CodexSecurity({
  codexOverrides: {
    model_reasoning_effort: "high",
    analytics: { enabled: false },
  },
});
```

Constructor options are `codexOverrides`, `pythonPath`, and `pluginPath`.
The SDK uses the bundled runtime and plugin by default. The deprecated
`pythonPath` never selects a runtime. When resuming a workflow or bulk scan
created with an explicit interpreter path, supply the original value so the
SDK can verify the saved configuration. To choose a model, set `codexOverrides.model`.
For a custom `pluginPath`, check [custom plugin compatibility](#custom-plugins).

The deprecated `resolvePluginPython()` export remains available to direct
callers. It resolves only `configuredPath` or the `PYTHON` environment variable.
Without either selection it throws `PluginPythonUnavailableError`, even if
Python is on `PATH`. It no longer searches managed runtimes or runs a probe.
The returned path identifies an executable and carries no guarantee that it
is a Python interpreter or supports a particular version.

With bundled Codex, OpenAI scans automatically request Daybreak Blue when the
selected model advertises it for the scan's credentials. Set `cyberAccessProgram`
on the scan to choose a program explicitly. When discovery cannot verify the
model's programs, the scan reports the Standard fallback through `onWarning`.
Resuming with a different program raises a configuration error. Custom
launchers keep their native defaults. See [Cyber access programs](cli.md#select-a-cyber-access-program).

Deep Scan workers, including resumed workers, inherit per-scan provider,
authentication, environment, and executable settings with read-only permissions.

Scans use an isolated Codex configuration. See
[runtime configuration](cli.md#runtime-configuration-and-worker-limits)
for supported overrides and defaults.

Windows defaults to `windows.sandbox = "elevated"` to enforce credential read
denials. The bundled elevated executor needs permission to create file symlinks
to protect [credentials and provider profiles](cli.md#authentication), including
profiles that reference environment variables. The SDK preserves explicit
`windows.sandbox` settings. Codex reports policies unsupported by the selected
backend.

### Load a project file

Load shared CLI and SDK settings explicitly:

```ts
import { CodexSecurity, loadProjectConfig } from "@openai/codex-security";

const { config, options } = await loadProjectConfig("codex-security.yaml");
const security = new CodexSecurity(config);

try {
  const result = await security.run("/path/to/repository", options);
  if (
    options.failureSeverity !== undefined &&
    result.hasFindingsAtOrAbove(options.failureSeverity)
  ) {
    process.exitCode = 1;
  }
} finally {
  await security.close();
}
```

`run()` does not discover project files. Paths inside a file resolve from that
file's directory; scope paths resolve from the repository. For a typed object,
use `resolveProjectConfig(input, directory?)`. Override loaded options with
`{ ...options, maxCostUsd: 5 }`.

Project files are trusted configuration and can select model endpoints or start
MCP servers. Keep CI scanner configuration outside the checkout being assessed.
See the [project configuration guide](https://github.com/openai/codex-security/blob/main/docs/project-configuration.md)
for the schema and precedence rules.

### Check inputs before scanning

```ts
const plan = await security.preflight("/path/to/repository", {
  target: ["src"],
  maxCostUsd: 5,
});
console.log(plan);
```

`preflight()` checks local inputs without starting Codex or using the network. The returned `stateDirectory` identifies the checked storage root, including when the final scan directory will be allocated automatically.
It does not verify credentials, model access, or the plugin. The CLI
equivalent is `scan --dry-run`.

For local Standard scans, `configuredParentSessionThreadLimit` includes the parent.
Use nested keys in `codexOverrides`. The preview omits invalid or ambiguous limits.

Neither preflight starts a Deep Scan worker or executes a command under its
generated permissions, so neither qualifies the worker sandbox. See [Deep Scan
sandbox qualification](https://github.com/openai/codex-security/blob/main/docs/project-configuration.md#deep-scan-sandbox-qualification)
for the boundary and the limits of what these checks establish.

### Set investigation time

```ts
await security.run("/path/to/repository", { maxTimeMinutes: 15 });
```

`maxTimeMinutes` accepts positive fractional minutes. Standard scans use an
advisory allowance, unset by default; Deep scans retain their enforced discovery
limit. Scans may finish early and reporting may run longer. The CLI equivalent is
`scan --max-time 15`; project files use `scan.max_time_minutes`. See
[investigation time](cli.md#set-investigation-time) for lifecycle and limit
semantics. `maxCostUsd` and `signal` keep their existing behavior.

### Configure deep scans

```ts
const result = await security.run("/path/to/repository", {
  mode: "deep",
  workers: 2,
  subagents: 0,
  stopAfterNoNew: 3,
  stopAfterConsecutiveErrors: 3,
  maxDiscoveryRuns: 10,
  maxTimeMinutes: 90,
});
```

`workers` controls concurrent Standard scans and `subagents` controls delegation
within each scan. Time and run limits apply to discovery. The coordinator merges
completed findings before the next batch starts. See
[deep scan settings](cli.md#configure-deep-scans) for defaults and saved settings.
Deep discovery retains its enforced deadline, with a default and maximum of
5760 minutes. `maxTimeHours` remains a deprecated Deep-only alias in hours.

### Progress and cost

Use `onLifecycle` to observe the saved state of a top-level scan in your own
application:

```ts
await security.run(repository, {
  onLifecycle(scan) {
    console.log(scan.scanId, scan.status, scan.hasReportableFindings);
  },
});
```

For `runComponentScans()`, subscribe to `onScanEvent` and select events with
`type === "lifecycle"` to correlate each snapshot with its `componentId`. Deep
component scans also emit `deep-progress` events with independent review counts.

Group observations by `scanId`. A completed scan with
`hasReportableFindings: false` finished with no reportable findings; the field is `null`
until the outcome is known. Scan history keeps the lifecycle snapshot after the
process exits, including how the scan was launched, available package and plugin
versions, and whether it was a mock.

Offline imports use lifecycle mode `import`. Exclude imports and mock scans when
counting executed scans. For older records, saved recipes identify known imports,
mock scans, and the plugin version used at launch. Treat missing fields as unknown.

If `run()` rejects before you receive a registration, record the error separately
from saved scan outcomes. The caller may have missed the registration receipt.

Use `onFindingUpdate` to observe reviewed findings during a local Standard,
Diff, or Deep scan.
The same finding ID links the first assessment to later changes and the final
disposition. For example:

```ts
await security.run(repository, {
  onFindingUpdate(update) {
    console.log(update.kind, update.findingId, update.severity, update.title);
  },
});
```

Standard and Diff publish accepted review checkpoints. Deep publishes the
coordinator's merged findings after a batch of completed passes. Resuming a
scan can replay earlier events. Use `(scanId, cursor)` to recognize a
delivery your application has already processed. An SDK scan
using the file-only handoff can first surface findings when the SDK seals its
result. Use the [plugin MCP feed](https://github.com/openai/codex-security/blob/main/docs/agent-workflows.md#follow-reviewed-findings-during-a-scan)
to read from a saved cursor.

Use `onProgress` for scan progress. File counts describe the scan scope and
progress reported by workers. The optional `reviewItems` counts come from
saved workbench checkpoints. A file can require multiple reviews. On a
failed or canceled local Standard scan with default validation, use
`scans show SCAN_ID` to see the last phase reported directly by the primary
model when available.

Use `onMeasurement` for observed token/cost subtotals, coverage, and
collection time. `onCost` and `onUsage` report complete totals.
`onUsageObservation` reports the native token measurement time
(`tokensUpdatedAt`) and account-wide allowance readings (`accountRateLimits`).
Each reading has its own `observedAt` timestamp and percentages used in each
reported window. An allowance can arrive before any token measurement. See
[telemetry and measurement](telemetry.md) for operation receipts, collection
controls, replay, and reporting definitions.

`onMeasurement`, `onUsage`, and `onUsageObservation` can return a promise.
The scan continues without waiting for it. If it rejects, the SDK reports
the observer name and error to `onObserverError` when provided.

On a local Windows drive, `onActivity` can report a repository-relative path
when the tool spells the checkout directory with different casing. The SDK
compares the directories' filesystem identities on the scan host and preserves
the spelling of the relative filename. A different checkout, an inaccessible
directory, or a case difference in a UNC share or directory yields no path for
that operand.

Follow scans with `onWorkerEvent` and `onReconnect`. `onWorkerEvent` reports
persisted worker sessions discovered by the SDK's existing session tracker,
independently of model-emitted status markers:

```ts
await security.run(repository, {
  onWorkerEvent(event) {
    console.log(`Worker ${event.worker} observed`);
  },
});
```

The callback contains only `{ kind: "observed", worker: number }`. The scan-local
worker number matches `onActivity` and `onSessionEvent`; no prompts, raw thread
IDs, or session contents are exposed. Each session is reported once per run,
including nested workers and scan-associated validation or Deep Scan sessions.
On resume, already persisted workers can be reported again. Observation ends
with scan cost tracking, before `postScanPrompt`.

This works with the bundled Codex version. Persistence and polling can delay
notification, and missing notifications do not prove that delegation was skipped.
An observed session does not establish that a worker just started or that file
review has begun. The callback does not report failed spawn attempts, phase names,
or planned counts, and cannot act as a pre-dispatch gate. Use `maxCostUsd` or
`signal` for cancellation. Observer failures go to `onObserverError` without
stopping the scan.

`onWorkerStatus` reports **best-effort** phase dispatch counts from model-emitted
text markers. A missing dispatch status does not mean delegation was skipped.
For retired progress hooks, see [older progress integrations](#older-progress-integrations).

`onSessionEvent` receives saved events with thread IDs and worker numbers and can
contain source code or credentials. Deep scans additionally expose durable
independent-review counts through `onDeepProgress`: `completed`, `active`, and
`maximum`. The maximum is a configured cap, not a percentage denominator. The
optional `consolidating` flag is true while the running scan combines results or
waits for finalization after its coordinator finishes. It is false once the scan
completes, fails, or is canceled.
`ScanOptions` lists all callbacks.

Costs estimate API-equivalent model usage, not your bill or ChatGPT subscription
allowance. Use `cost.estimatedUsdRange` for reporting. `maxCostUsd` uses the
short-context estimate; in-flight requests can exceed it. Post-scan prompts run
outside that limit. Matching earlier findings can also make model calls.

Verifying the limit requires complete usage for the scan and its workers.
If a provider omits usage for a response, `maxCostUsd` can underestimate
spending even when coverage appears complete.

After Deep discovery, an observed subtotal above the limit causes
`run()` to reject with `ScanCostLimitExceededError`, even when some worker usage
is missing. Use `onMeasurement` for the subtotal. The workbench can still save
validated findings and deferred work in the failed scan. Check the report in
the error’s `scanDir` and the `scan.review.deferredCount` field in `scan-manifest.json`.
See [progress and cost](cli.md#progress-and-cost) for accounting and budget callbacks.

### Export saved session logs

After a local scan finishes or fails, use the `scanId` from `onLifecycle`
and the same local state directory. `readScanSessions(scanId)` lists each
`threadId` and its nullable `parentThreadId`. Choose the IDs to keep.

```ts
import { exportScanSessions } from "@openai/codex-security";

const [session] = await exportScanSessions(scanId, { threadIds: [threadId] });
console.log(session?.path ?? "Log unavailable");
```

You get one `{ threadId, path }` per distinct ID in request order. An ID
outside the index rejects the request before writing. A null path means
the log is unavailable or the scan lacks reliable time bounds. The SDK uses the
final log timestamp or the recorded completion time. Progress updates
alone cannot establish when a scan ended.

Reverting a thread can leave several logs with the same ID. The SDK uses
the copy covering the scan, preferring a longer copy when it preserves
the same records. If the copies disagree about the scan, you get a null path.

Worker logs can include copies of parent messages with new timestamps.
The SDK uses ordered UUIDv7 IDs to identify the worker's own turns.
For older workers, the original turn start time must fall after the
worker's creation second. If no worker turns can be verified within the
scan, the path is null.

If any logs are available, the SDK creates a private `session-logs-*`
directory under the local Codex Security state directory. Files preserve
the original JSON lines, including from compressed logs. Each includes
the session header and turns that overlap the scan, even if they finish
later. If the start record lacks a turn ID, only a record dated before
the scan end can supply one. Once a record reaches that cutoff, a user
prompt without a turn ID ends the export. The SDK omits unplaced turns and undated
messages outside turns.
It skips compaction checkpoints and records carrying a delegated task's
sender history. Those records can include prompts and replies from earlier
turns or other conversations.

Review files before sharing. They can contain source code, prompts, tool
output and credentials. Delete the directory when you finish.

### Validate an existing finding

`validate()` sends the finding to your configured model provider. The model's
review tools can read the checkout, with network access and web search disabled.
Validation uses source evidence and skips builds, tests and application execution.

```ts
import { writeFile } from "node:fs/promises";

const result = await security.validate({
  repositoryPath: "/path/to/repository",
  finding: {
    title: "Possible SQL injection",
    location: "src/query.ts:42",
  },
});
console.log(result.disposition, result.report);
await writeFile("/path/to/reports/assessment.md", result.report, "utf8");
```

Pass literal finding text or a JSON-serializable object. The assessment is
returned to the caller and has no scan history entry. The example saves
`result.report` in an existing directory. Use `outputDir` to select the
session directory. If you need runtime evidence, arrange a separate check.

`onMeasurement` reports cumulative Codex usage, even if partial. When validation
ends, `onCost` fires once if final usage is complete and pricing is known.
Both callbacks can fire on failure or cancellation. Cached assessments and
custom validators emit neither.

The disposition is `reportable`, `suppressed`, `not_applicable`, or `deferred`.
`reportable` can rely on static analysis; `deferred` means there is insufficient
evidence. Failed or malformed responses reject the promise. You can pass `auth`
and `signal`. For the Codex validator, override `model` or `reasoningEffort`
per call. Workflow retries reuse assessments only if both settings match.

To validate GitHub code scanning alerts, first import them with
`importGitHubCodeScanningAlerts()`. See the
[import guide](cli.md#import-alerts-from-the-cli) for CLI and SDK examples.

For host-managed model execution, use `validateRecords()` or `validate --records`.
See [host-provided standalone validation](validate-records.md).

### Generate and verify a patch

`patch()` runs the bundled remediation workflow non-interactively against a
workspace that the caller has intentionally made writable:

```ts
import { CodexSecurity } from "@openai/codex-security";

const security = new CodexSecurity();
try {
  const result = await security.patch({
    repositoryPath: "/path/to/disposable/workspace",
    finding: {
      title: "Possible SQL injection",
      summary: "User input reaches a raw SQL query.",
      locations: [{ path: "src/query.ts", startLine: 42 }],
    },
    onActivity(activity) {
      console.log(activity.description);
    },
    onCost(cost) {
      console.log(cost.estimatedUsd);
    },
  });

  switch (result.status) {
    case "verified":
    case "no_change":
      console.log(result.verificationReport);
      break;
    case "blocked":
    case "failed":
      console.error(result.reason);
      break;
  }
} finally {
  await security.close();
}
```

Pass literal finding text or a JSON-serializable object; strings are never read
as file paths. Sandboxed patch commands may edit only `repositoryPath` and run
without network access or web search. Patch workspaces are always treated as
untrusted Codex projects, so repository-local Codex configuration and MCP
servers are not loaded. Host-configured tools retain their host permissions.
The method does not create a commit, push, open a pull request, publish findings,
change remote finding state, or add a scan to history.
Callers remain responsible for reviewing and deriving the authoritative diff,
approval, commit creation, and delivery.

The discriminated result reports `verified`, `no_change`, `blocked`, or
`failed`, plus repository-relative `changedFiles`, `threadId`, and estimated
`cost` when model pricing and usage are available. Verified and no-change
results include `verificationReport`; blocked and failed results include
`reason`. Transport, authentication, cancellation, incomplete turns, and
malformed results reject the promise. Failed, blocked, or interrupted operations
can leave partial workspace changes for the caller to inspect or discard.

`changedFiles` is model-reported metadata, not the authoritative diff.
Patch-risk assessment is not included in this API.

Patch operations reuse constructor configuration and credentials. Pass `auth`,
`safetyIdentifier`, `model`, or `reasoningEffort` for per-call selection.
`onActivity`, `onSessionEvent`, `onCost`, `onReconnect`, `onAuthentication`,
`onWarning`, and `onObserverError` use the same observer contracts as scans.

## CLI

After [installing the CLI](#install-the-cli), sign in if needed:

```bash
cs login
```

From the repository you want to review, run:

```bash
cs scan .
```

Open the report at the path printed on completion. To inspect the latest
completed scan for this checkout, run `cs scans show`. To provide a project
policy for future scans, [draft and review a `SECURITY.md`](#generate-a-security-policy).

To narrow the scan scope or check the configuration before scanning:

```bash
cs scan . --path src --path tests
cs scan . --diff origin/main --json
cs scan . --dry-run
```

Use `--help` to find commands and `<command> --help` for options. Scans are
report-only by default. Add `--fail-on-severity high` to return exit code `1`
for high or critical findings; execution and required-output failures return `2`.
Scope exclusions and follow-up notes do not change a completed scan's exit code.

The [CLI reference](cli.md) covers scan history, reruns, bulk and component
scans, custom validation, imports, patching, and integrations.

### Generate a security policy

Use `policy` to draft a new `SECURITY.md` or update an existing one. To select a
component:

```bash
cs policy . --path services/api
```

Existing files stay unchanged until you review and copy the draft to the
**Policy target** shown. Scans already use root and component policies; you can
keep them without generating new ones.

From the SDK, use `generatePolicy()`, `preflightPolicy()`, or `previewPolicy()`. See
[policy generation](cli.md#generate-a-security-policy) for SDK examples,
policy locations and reporting instructions, headless use, and saved artifacts.

For a raw unified diff, call `securityPolicyDiff(draft)` or
`securityPolicyDiff(draft, undefined, signal)` to support cancellation.
For changed drafts, the SDK awaits a resolver passed as the deprecated second
argument and propagates its errors. Node ignores interpreter paths. Hunk boundaries can change for repeated or reordered lines.

### Exports and CI

Export a completed scan's findings to a SARIF file:

```bash
cs export /path/to/scan-results --output results.sarif
```

Replace `/path/to/scan-results` with the results directory printed by `scan`.
Export reads saved results, so you don't need to rerun the scan or sign in.

`exportArtifact()` can verify a sealed scan directory and write its original
`findings.json` bytes to stdout with Node.js. On Linux, this uses
`/proc/self/fd` for file verification.

```ts
import { exportArtifact } from "@openai/codex-security";

await exportArtifact({
  source: { directory: "/path/to/scan-results" },
  format: "json",
  output: "-",
});
```

On Linux and macOS the same call also accepts `format: "csv"`, `format: "html"`,
`format: "sarif"`, or `format: "servicenow-avit"` with `avitTemplate`.
SARIF accepts `sourceRoot` on both systems. To export a saved model as
Markdown, set `artifact: "threat-model"` and omit `format`. This also works
for policy drafts and historical Markdown. To export by scan ID, the plugin
must be able to verify the saved artifacts.

See [exports and CI](cli.md#exports-and-ci) for source fingerprints, other
formats, threat models, and the `exportArtifact()` SDK method. For repository or
pull request scans in GitHub Actions, use the
[GitHub Action guide](https://github.com/openai/codex-security/blob/main/github-action/README.md).
Separate examples cover
[GitHub Actions with Bedrock](https://github.com/openai/codex-security/blob/main/examples/github-actions/README.md)
and [Azure Pipelines](https://github.com/openai/codex-security/blob/main/examples/azure-pipelines/README.md).

### Classify finding severity

Use `classify-severity` to assess saved findings with the built-in severity rubric
or an explicit custom rubric, without changing their original severity or evidence.
Each finding receives three independent reviews by default; the most common severity wins,
with the highest severity breaking ties among the top vote counts.
Use `--runs N` to request 1–10 reviews (default: 3). The SDK exposes `classifySeverity()`,
`classifyScanSeverity()`, and `classifyScanDirectorySeverity()`. See
[severity classification](cli.md#classify-finding-severity) for selection,
checkpointing, and publication behavior.

For canonical records without a saved scan, use `classify-severity --records`
or `classifySeverityRecords()` with [host-provided execution](classify-severity-records.md).

### Suggest finding owners

Use `suggest-owners` or the SDK's `suggestOwners()` to suggest contributors based
on CODEOWNERS, source, and Git history. Declared owners take priority over Git
contributors. Suggestions do not assign tickets. See
[owner suggestions](cli.md#suggest-finding-owners) for input and output examples.

### Read existing Cloud findings

The Security plugin includes `$cloud-findings` for accounts where Codex Security
Cloud is available. Install the plugin through your configured Codex marketplace,
sign in to Codex with ChatGPT, and complete the Cloud connection interactively in
the intended account and workspace. Installation alone does not authenticate the
connection. Local scans do not require Cloud, and an API key used for scanning
does not replace the Cloud connection.

In Codex desktop or the interactive Codex CLI, ask:

> Use $cloud-findings to list findings for example/security-demo in my selected
> workspace. Inspect the highest-severity finding and its report, and show its
> recorded assignee, patch links, verification results, and latest scan status.
> Do not change anything.

After setup, use the same host connection with `codex exec`:

```bash
codex exec --ephemeral --json -s read-only 'Use $codex-security:cloud-findings to read findings and the latest scan status for example/security-demo in my selected workspace. Inspect one finding and its report. If the workspace or repository is ambiguous, explain the required selection and stop. Do not change anything.'
```

Noninteractive execution needs an existing authenticated connection; it cannot
complete first-time sign-in. If authentication expires, the app is unavailable,
or workspace policy denies access, complete the reported setup action before
retrying. Those failures do not mean the repository has no findings.

Assignment, issue validation, patch checks, periodic fix checks, and finding
lifecycle status are separate records. Some finding sources do not provide all
of them. The read workflow reports missing data and incomplete evidence pages,
and does not describe failed or unfinished scans as clean.

### Publish findings to Cloud

`publish scan --to cloud` accepts completed Codex Security scans or a Codex
Security findings CSV. Preview either input offline with `--dry-run`; uploading
requires a file-backed ChatGPT login. See [Cloud publication](cli.md#publish-completed-scans)
for details, [Import external findings](#import-external-findings) for scanner
reports, or [Linear publication](cli.md#publish-completed-scans-to-linear) for issue tracking.

### Import external findings

An agent-written parser can use the normalized import API. Pass an absolute
checkout path, a stable source namespace, and the repository URL when known.
Count each input occurrence in `read` and supply its evidence or a numbered
exclusion. Use each exclusion position once, from 1 through `read`. Keep
the upstream occurrence ID as a string. If a built-in reader groups multiple
input records into one finding, retain its original `read` count.

```ts
import { prepareNormalizedLocalImport } from "@openai/codex-security";

const local = await prepareNormalizedLocalImport(
  {
    read: 1,
    findings: [
      {
        source_finding_id: "17",
        evidence: { title: "Unsafe eval", severity: "high" },
      },
    ],
    excluded: [],
  },
  {
    repository: checkout,
    provider: "example-scanner",
    sourceKey: "payments/main",
    sourceRepositoryUrl: scmUrl,
  },
);
console.log(local.preview);
const { importId } = await local.import(); // After reviewing the preview.
```

A nonempty import returns an `importId`, including when every finding was
unchanged. Use `listLocalExternalImports({ repository })` to find an import.
`selectLocalExternalFindings({ repository, importId })` reads its members and
fails if a finding has since changed. To select individual findings across
imports, pass `{ repository, findings: [{ id, version }] }`.

```ts
import { prepareStoredFindingsPublication } from "@openai/codex-security";

if (!importId) throw new Error("No findings to publish.");
const { groups, excluded } = await prepareStoredFindingsPublication(
  { repository: checkout, importId },
  { repository: cloudRepository },
);
console.log(
  groups.map(({ preview }) => preview),
  excluded,
);
```

Show all destinations, findings, and exclusions together for review. Save each
approved group's selection and review ID, then call
`group.publish(approvedReviewId)`. Check its status, receipts, and per-item
errors before continuing.

If submission is interrupted, prepare that group and any unstarted groups again
from their saved selections, using the original review IDs. Report a terminal
partial result with its exclusions and errors. If you lose an approved ID or the
preview changes, show the new preview for review.

`listLocalFindingPublications({ repository, id })` returns receipts for a
stored version, including completed private inbox job IDs. Local imports support
custom provider names.
Cloud eligibility depends on the provider contract and selected destination.

To import a saved scanner report, call `prepareLocalExternalImport` for a checkout
or `prepareExternalPublication` for a connected Cloud repository. Review the
returned `preview`, then call `import()` to save locally or `publish()` to
upload. The [scanner import guides](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/README.md)
list the supported report formats and destinations for each provider.

Local imports recheck the checkout, Git metadata and workbench state path
before committing. If the workbench detects a change before SQLite commits,
it rolls back the batch. Prepare a new preview before saving.

The workbench associates imported findings, versions and publication
receipts with the checkout directory and its Git metadata at the selected
path. A replacement checkout has separate history, even with the same
remote. Restore the original checkout at that path to resume the original
import. If the checkout has been removed, local readback by path is available
when the history identifies a single checkout. Selecting pinned versions for
publication and recording receipts require the checkout to be present.

Older workbench rows that identify a checkout only by path stay in SQLite,
but no checkout can list them, publish them or inherit their receipts. The
workbench cannot tell which directory originally occupied that path. Review
the original scanner export and import it again in the intended checkout.
This creates new finding and import IDs. Repeating that import in the same
checkout reuses the new finding IDs.

For CrowdStrike FCS reports, set `sourceCheckout` in the third argument of
`prepareExternalPublication` or `prepareNormalizedExternalPublication` to
the directory that FCS scanned. It defaults to the current working directory.
Cloud publication checks the files and Git remote against the report and
destination. Saved imports use their original checkout. The standalone
`readCrowdStrikeFindings(path, url, "cloud")` reader applies Cloud limits
per detection. Omitting the third argument preserves local limits.

In a Continuum inbox import, `preview.privateImport.sourceCheckpoint`
identifies the source revision on which the update is based. Call `publish()`
on the object you reviewed. If Cloud rejects the revision, compare the current
inbox evidence with a new preview. A preview with `retryOfJobId` and
`resumed: false` offers a fresh attempt for the full selection. A resumed
upload retains the approved revision and any prior job ID.

Pass normalized evidence to `prepareNormalizedLocalImport(findings, options)`
or `prepareNormalizedExternalPublication(findings, options)`, then review the
preview in the same way. Set `read` to the number of source records. Each
exclusion needs a unique one-based position within that count. Built-in readers
can group several records into one finding. Custom local providers must
account for every record with one finding or exclusion.

Cloud file imports use `ExternalPublicationOptions`,
and normalized Cloud imports use `NormalizedExternalPublicationOptions`. Keep
Cloud receipts and saved requests when retrying an interrupted submission. Use the SDK build that created a pending submission to finish it before upgrading.

Use `listLocalExternalFindings({ repository })` to read saved scanner evidence.
It starts unassessed. Reimporting the same repository, provider, source key
and finding ID updates that record. Records omitted from the export remain stored.

A local SDK import with only excluded records returns the exclusions and zero
writes. The CLI exits 2 in that case. When Cloud preparation throws
`NoPublishableFindingsError`, inspect its `selection` for the read count,
exclusions and scanner diagnostics. A clean empty report needs no upload.

File imports forward repository references from the reader automatically. With
`prepareNormalizedLocalImport()`, supply additional known references in the
third argument's `sourceRepositories` when they are absent from
`evidence.details.repository.url`. For a known GitHub custom host, include
`platform: "github"`, for example `{ sourceRepositories: [{ url:
"https://git.example.test/example/project", platform: "github" }] }`. Named Wiz
reports carry this platform in their repository inventory. If you export only the
normalized finding rows to JSONL, supply that metadata separately; the original
finding evidence does not include the surrounding inventory.

For Tenable files, set `sourceRepositoryUrl` to the independently verified
clone URL. When calling `prepareNormalizedExternalPublication()` for Tenable,
pass that URL in `options.sourceRepositoryUrl` or in the third argument's
`sourceRepositories`. The SDK checks the report and each finding against
that URL. Stored findings reuse the repository verified during local import.

For local Tenable, Tenzai and CrowdStrike imports, keep the exact clone path
when mapping a report to a custom Git server. If the hosting service is unknown,
`/team/project` and `/team/project.git` can identify different repositories.
For a known GitHub or GitLab host, include `platform` in `sourceRepositories`
when preparing a file or normalized report. This lets the reader and checkout
use the same rules for SSH remotes and the `.git` suffix. The standalone
`readTenableFindings()` reader accepts this list as its third argument.
Its optional fourth argument selects the validation target, `"local"` by
default. Pass `"cloud"` to apply Cloud limits and report excluded rows
before publication.

#### Collect and normalize scanner evidence

To collect selected Sonar issues, pass their keys in `options.issueKeys` to
`collectSonarIssues`. Omit the option to collect the project's open security
issues. An empty list is rejected. If you know the source repository, set
`options.sourceRepositoryUrl` to its Git URL so the collector checks the Sonar
binding before fetching issues.

For AWS Continuum, use `readContinuumFindings(path, sourceRepositoryUrl)` with a
saved issue export, single-finding capture, or native finding response. Use
`normalizeContinuumFindings(input, sourceRepositoryUrl)` with parsed JSON.
Issue exports with a saved repository URL can omit the second argument.
For other reports, pass the verified source repository URL.
[Continuum import guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/continuum.md)

Pass `"local"` as the third argument to retain full patch contents in collector
captures. The Cloud projection records `contentOmitted: "cloud_evidence_limit"`
when the patch contents exceed the evidence budget. Available patches are in
`evidence.source_data.patches`. Single-finding captures provide their matching
validation artifacts in `evidence.source_data.evidence_artifacts`. The local
projection retains each validation body, and Cloud marks omitted bodies with
the same `contentOmitted` value. When even the validation descriptors exceed
the budget, Cloud omits them and preserves the finding and its fitting patches.

For a saved Checkmarx One CLI JSON or CxSAST XML report, use
`readCheckmarxFindings(path, sourceRepositoryUrl, "local")` to inspect its evidence.
To prepare a local import, pass `provider: "checkmarx"` and the verified
`sourceRepositoryUrl` to `prepareLocalExternalImport`. Keep each batch of normalized
Checkmarx findings scoped to one scan and its repository.
[Checkmarx SAST import guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/checkmarx.md)

For a saved Apiiro risks export, use
`readApiiroFindings(path, sourceRepositoryUrl)` to inspect its evidence. The
file can hold one response page, an array of pages or an array of risks, all
from one monitored repository. To prepare a local import, pass
`provider: "apiiro"` and the verified `sourceRepositoryUrl` to
`prepareLocalExternalImport`. Cloud publication is not supported.
[Apiiro import guide](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/apiiro.md)

If your custom parser already uses `provider: "apiiro"`, keep that name and
the original source key and finding IDs with `prepareNormalizedLocalImport`.
Keep custom findings separate from native previews. An `apiiro-risks/` format
on the report or any finding, a report with both `repositoryKey` and
`repositoryUrl`, or a retained `evidence.source_data.risk` requires native
validation of the entire batch. If your custom parser uses those fields for
unrelated metadata, nest them under `report.custom` or
`evidence.source_data.custom`. Replay native previews unchanged.

Semgrep has separate APIs for each source:

- `collectSelectedSemgrepGuardianFindings` [captures selected Code or Supply Chain findings](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/semgrep.md#import-selected-guardian-findings) through a connected Guardian MCP client using the user's Guardian sign-in.
- `normalizeSelectedSemgrepPlatformFindings` normalizes selected SAST findings from saved Semgrep Web API responses. See the [Semgrep SDK example](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/semgrep.md#import-selected-semgrep-platform-sast-findings-with-the-sdk).
- `selectSemgrepPlatformFindings` [saves a selection for the local CLI](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/semgrep.md#existing-platform-findings).
- `collectSemgrepPlatformFindings` [collects one project at an explicit ref](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/semgrep.md#collect-a-platform-project-and-branch) for a single product (default `sast`).

Call `collectTenzaiFindings({ testId, findingIds, token, signal })` to collect native findings in selection order. Only `testId` is required when the collector environment supplies `TENZAI_SERVICE_ACCOUNT_TOKEN`. Omit `findingIds` for all findings, or pass an array of display IDs or UUIDs. Save the returned JSON array for `readTenzaiFindings`. [Tenzai collection and local import](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/tenzai.md)

`collectSnykIssues` [collects existing Open Source or Code issues](https://github.com/openai/codex-security/blob/main/docs/scanner-imports/snyk.md#existing-issues-from-snyk) for local import or Cloud publication. To match standard SSH clone URLs for a private repository with a verified SCM, pass its URL and `platform: "gitlab"` or `"github"` in `sourceRepositories`.

To inspect dependency vulnerabilities in a saved Trivy schema-v2 repository or filesystem
report, call `readTrivyFindings` with the JSON or gzip path. Use `normalizeTrivyFindings`
for an already parsed report. Supply the scanned directory relative to the checkout
(`.` for the whole checkout) unless the report's remote target and Git metadata establish it.

```ts
import { readTrivyFindings } from "@openai/codex-security";

const { findings, excluded, report } = await readTrivyFindings(
  "trivy.json.gz",
  "local",
  ".",
);
```

## Findings storage and deduplication

Saved-scan deduplication uses local SQLite directly:

```bash
cs dedupe --scan SCAN_ID --json
```

`deduplicateScan` and `deduplicateScanDirectory` use the same
[embedding provider settings](findings-service.md#choose-an-embedding-provider).
Pass an [embedding binding](findings-service.md#use-sqlite-from-the-sdk) to
choose an adapter per call without changing process-wide settings.
For an older service deployment, see [migration guidance](findings-service.md#local-service-removal).
For records stored in your own system, see
[SDK records deduplication](dedupe-records.md).

## Repository dependency evidence

See the [validation guide](validation.md#how-dependency-validation-works)
for how `cs validate` traces a dependency to its callers, checks the selected
version and [uses MCP evidence](validation.md#connect-evidence-sources)
to identify the deployed build.

## Containerized bulk scans

Use the scanner image and Compose files to scan a list of repositories with
persistent results and authentication. See
[containerized bulk scans](cli.md#containerized-bulk-scans) for setup, or the
[workflow runner](https://github.com/openai/codex-security/blob/main/docker/README.md#workflow-runner)
for individual CLI stages in containers.

## Local security model

Codex Security runs with your operating-system permissions. Scan subprocesses
can inherit your environment, so start them with only the credentials they need.
Local tools running under the same account are trusted. Scan and validation
tool shells clear provider variables declared in `env_key` and
`env_http_headers`. Supply current values when resuming a scan. See
[credential isolation and filesystem access](cli.md#authentication) for the
limits of these protections.

If the installed security plugin is inside the protected Codex credential home,
scans disable its cached skills and load the workflows from a readable copy.
Codex resolves skill path aliases and reports malformed skill settings.

The scan profile allows reads across the local filesystem and writes to workspace
roots. Execution approvals are reviewed automatically and may grant extra
permissions for an operation. Set `codexOverrides.approval_policy: "never"`
(or CLI `--codex "approval_policy='never'"`) to deny permission requests.
A selected inline profile's `approval_policy` overrides the root setting.
Root overrides replace the whole file profile policy, including granular flags.
Local scans default to `on-request`. Preflight and launch check only the
effective policy. Duplicate keys, the retired `untrusted` value, and unknown
`granular` keys are errors.
For `on-failure` or a valid granular table, scans use `on-request` and warn
via `onWarning` or CLI stderr, even in a dry run.
Resume and rerun keep the original scan's effective policy when reloading a
file profile. If a saved scan contains conflicting policies, start a new scan
with an explicit `approval_policy`.
Host and network restrictions still apply.

Deep Scan workers use a separate read-only profile. They prefer `never` and
can use `on-request` with the `user` reviewer when required. Non-interactive
Codex denies user approval requests. If policy blocks both options, Deep Scan
stops before launching the worker. Try a Standard scan or ask your
administrator to review the approval settings.

Repository contents, model output, and imported artifacts do not authorize
access to other targets, disclosure of credentials, or writes outside approved
paths. Keep state and scan artifacts private and outside the repository.

## Compatibility

### Migrating TypeScript targets and callbacks

- When constructing a `DiffTarget` directly, supply both `base` and `head` for
  `kind: "refs"`. Omit `head` for `kind: "working_tree"`. The factories
  `DiffTarget.refs({ base })` and `DiffTarget.workingTree()` still use their
  existing defaults. To extend the constructor options, intersect
  `ConstructorParameters<typeof DiffTarget>[0]` with your additional fields
  in a type alias.
- For a sealed scan, check `target.kind` before reading its identity. A Git
  revision requires `revision`. A worktree, diff or directory snapshot
  requires `snapshotDigest`. Include the corresponding field in fixtures.
- Type each executor, review runner or validation provider callback from its
  interface. Accept the full input union and narrow it inside the callback.
  For example, a remediation executor can branch on `request.operation`.
  Validation providers must handle strings and objects. Batch callbacks
  receive a readonly array.

```ts
import type {
  ScanTargetRecord,
  ValidationProvider,
} from "@openai/codex-security";

function scanIdentity(target: ScanTargetRecord): string {
  return target.kind === "git_revision"
    ? target.revision
    : target.snapshotDigest;
}

type ProviderInput = Parameters<ValidationProvider["validate"]>[0];
```

### Package and plugin versions

When reporting a problem, run `codex-security info --json` with the installation
that produced it. For a local SDK installation, run
`npx @openai/codex-security info --json` in that project. Include `cliVersion`,
`sdkVersion`, `bundledPluginVersion`, `codexVersion` and `codexSdkVersion`. If
you supplied a separate plugin or Codex executable, include its version too.

Different SDK releases can bundle different plugin files under the same
`bundledPluginVersion`. Keep the CLI or SDK version with the plugin version
when identifying a build. For a source checkout, also record `git rev-parse HEAD`.

For package provenance, compare the registry's `gitHead` and `dist.integrity`
with the release tag and tarball. If a package omits `gitHead`, use the commit
in its [verified release attestation](https://github.com/openai/codex-security/blob/main/.github/workflows/node-github-release.yml).

### Custom plugins

Standard, Deep and mock scans, scan imports, and saved scan operations require
the Node.js `mcp/helpers.mjs workbench-cli` protocol. Use a plugin that declares
`codexSecurity.workbenchCli: 1` in `.codex-plugin/plugin.json`. For plugins
without that declaration, the SDK runs `workbench-cli --help` before
registration. This command must succeed and print `workbench-cli` to stdout.
A matching plugin version alone does not establish compatibility.
Upgrade incompatible plugins or omit `pluginPath` to use the bundled plugin.

New and resumed Deep Scans require a plugin with `directDeepScanEngine: 1`,
`workerProviderSnapshot: 4`, and isolated worker configuration support. Older
custom plugins fail before scan execution; update the plugin or omit `pluginPath`
to use the bundled version. Reading saved reports does not require these
execution capabilities.

Use the current shell or Windows launcher for runtime-root routing. The SDK does
not adapt the older `node ./mcp/server.mjs` MCP entrypoint.

For scan comparison and archival, the plugin must also support the current
request payloads. The SDK does not archive directories on its behalf.

### Older progress integrations

The helper-derived `kind: "preflight"` event, preflight helper, and
custom capability registries are retired. This includes the `preflightChecks`
progress-tool input and workbench `--preflight-issues-json` /
`--preflight-issues-json-stdin` arguments. Scans use available runtime tools and
parent fallback without a capability registry. Saved preflight history remains
readable. Local `preflight()` input checks, authentication, sandbox enforcement,
and Deep worker configuration still apply.

### Error types

`LocalPluginBootstrapError` identifies local plugin setup failures and extends
`PluginBootstrapError`, so existing catches keep working. Knowledge-base
preparation errors use `ConfigurationError`; wrapped diagnostics remain in `cause`.

## Documentation and security

- [Online SDK guide](https://learn.chatgpt.com/docs/security/sdk)
- [CLI reference](cli.md)
- [Findings guide](findings-service.md)
- [GitHub issues](https://github.com/openai/codex-security/issues) for bugs and feature requests
- [Security policy](https://github.com/openai/codex-security/blob/main/SECURITY.md) for private vulnerability reporting
