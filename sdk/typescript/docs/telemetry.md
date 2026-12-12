# Telemetry and measurement

Codex Security keeps model-request attribution, native analytics, local usage
accounting, and host-owned telemetry export separate. It does not configure a new
remote collector.

## Controls and collection

Native `analytics` and `otel` settings keep their Codex semantics. Scan profiles,
project settings, and explicit overrides keep their native precedence. Per-scan
settings are not merged into shared credential configuration. Discovery, reducer,
and resumed workers inherit their scan's settings. Worker runtime snapshots live
under the credential home denied to model tools. OTel exporter configuration can
contain authentication headers, so it is excluded from model-readable preflight
files and saved scan recipes while remaining available to native execution.

For authentication/bootstrap commands and stored-account CLI app-server startup,
automatic inheritance covers analytics consent and request metadata. OTel
exporters come from the selected native home or existing explicit runtime
configuration; ambient/profile exporter settings are not copied when
authentication selects another home. The pinned runtime cannot load a separate
private profile for these helpers without changing authentication/state identity.
The wrapper does not copy inherited exporter headers into arguments or
temporarily rewrite shared settings.

Request metadata includes command, surface, package/plugin versions, configured
provider family, and scan mode when available. Wrapper operations and workers add
opaque operation, attempt, and parent-attempt IDs. IDs are join keys, not metric
labels. Hosted scan execution receives the same attribution in
`request.runtime.requestMetadata`. Provider selection and forwarding belong
to the executor. Hosted receipts omit the provider family when it is unknown.
Native analytics opt-out does not remove request attribution or configure an OTel
exporter. Hosted schema and checkout preparation precede the SDK invocation;
rejections at that boundary remain the host's responsibility to record.
The [hosted remediation executor](./hosted-remediation.md) owns request
attribution, durable attempt tracking, and usage reporting for
`runHostedRemediation`.

Local operational receipts are saved under `telemetry/` in the existing Codex
Security state directory. These are local history, not an analytics upload.
Removing that directory removes these receipts and their resume bindings.
Receipts are never written inside the protected repository; a journal failure
remains observable and does not override the main operation.
Retention and remote deletion in a host's collector remain the host's
responsibility. Existing scan output, diagnostics, and explicit feedback retain
their existing behavior.

## Compare registered scans

Run the report on the machine that holds the scan history. The first command
selects the current repository, including its linked worktrees. The second
selects scans saved under an output directory.

```sh
codex-security scans list --analytics --json
codex-security scans list --scan-root /path/to/results --analytics --json
```

The CLI joins local workbench history to the operation journal by `scanId`.
The report makes no model calls, uploads nothing, and omits paths, scan IDs,
and finding text. Omit `--analytics` to inspect individual scans.

`totals` includes one snapshot per registered scan across the CLI, SDK, and
plugin. `cohorts` groups those scans by launch configuration and observed
native settings. Reruns create new scan IDs. Resumes and cached returns reuse them.
The report excludes imports and known mocks. `unknownMock` counts included
older records without a mock marker.

An invocation that fails before registration can appear only in the journal.
Launch settings come from the original attempt's terminal receipt. Direct
plugin scans and interrupted attempts can lack that receipt, so some
settings stay unknown. `journalParseFailures` covers the whole journal.

### Reading the report

- `reports` counts registered scans that returned a fresh, checked report
  (`ready`), ended without returning one (`notReturned`), or lack conclusive
  evidence (`unknown`). Running scans, older receipts and disagreements with
  saved status can leave readiness unknown. `readyRate` is the fraction ready
  across all included scans. It is null for an empty group or any unknowns.
  A clean scan, a budget stop or deferred review can still produce a report.
- `reports.elapsedMs` measures time to the first observed checked report.
  Across resumes, it includes wall-clock time between attempts. A missing
  initial attempt or unusable timestamps can leave a ready scan untimed.
- `policyRefusals` counts scans with a refusal on any observed turn
  (`observed`). Of those, `withReport` and `withoutReport` count known
  outcomes. The remainder have unknown readiness.
  `noneObserved` requires at least one observed model
  terminal. `unknown` means no refusal evidence or observed terminal.
  Turn coverage is partial. These counts cannot establish why a scan stopped.
- `features` counts requested options among `configuredScans`.
  `cliOverrides.samples` counts launches with recorded configuration sources.
  Parser rejections are excluded.
- `trustedAccess` uses the last advisory for each scan. `nativeFailures`
  counts failures by attempt, including attempts followed by a successful resume.
- `findings` counts occurrences at sealing. A completed scan with no findings
  contributes zero in each severity category. Unknown counts do not contribute
  samples. `thresholdMet` counts scans whose last attempt recorded
  `severityThresholdMet: true`. Later CLI steps can still change the exit code.
- `findingHistory` groups occurrences using stable identities and saved
  matches within the selected completed scans. It counts repeated identities,
  current triage status per identity, and remediation attempts. `unreviewed`
  means no saved decision. `open` includes reopened findings.
  `ungroupedOccurrences` counts occurrences without a mapped identity.
  Matching and review can change these totals.
- `stopReasons` distinguishes Deep Scan saturation, time and run limits,
  and budget stops. `capped` means the precise limit is unclear.
  `withDeferredReview` counts completed scans with unfinished review items.
  `budgetStops` includes overruns detected after a report was sealed.
- `observedTokens` includes measured usage from failed and canceled work.
  `usageCoverage` counts complete, partial, and unavailable measurements.
  `tokensByRole` requires parent and worker subtotals that sum to the
  measured total.
- `observedCostUsd` covers only priced scans. Check `unpricedScans` and
  `incompletePrices`, which counts estimates with partial usage or an older
  token subtotal. A missing upper estimate makes the maximum null. Both
  bounds are null when there are no prices.
- `estimatedUsdPerReadyReport` divides the group's estimated spend, including
  failed and canceled scans, by its ready count. It is null with no ready
  reports, any unknown readiness, or incomplete usage or pricing. An absent
  upper price leaves `max` null. The estimate excludes unregistered attempts.

Timing distributions report the sample count and nearest-rank p50 and p95.

| Metric               | What the clock measures                                  |
| -------------------- | -------------------------------------------------------- |
| `registrationMs`     | Original SDK attempt start to observed registration      |
| `completedElapsedMs` | Registration to recorded completion, including pauses    |
| `phaseStartedMs`     | Registration to the first observed entry into each phase |
| `firstReportableMs`  | Registration to the first positive reportable count      |

The last three distributions use completed scans. Individual lifecycle
records also report `elapsedMs` for failures and cancellations. Missing
phase transitions stay absent. A reportable count can be revised or first
arrive at sealing. These offsets cannot measure active worker time.
Attempt duration includes setup and work after sealing.

SDK hosts can pass saved list entries and optional journal events to
`summarizeScanAnalytics(scans, events)`. For a live view, pass
`{ lifecycle }` entries from `onLifecycle`. The last snapshot for each scan
wins. The CLI also queries the workbench for `findingHistory`.

### Comparing configurations

Repeat scans in alternating order with the same checkout, scope, rubric,
and budgets. Compare sample sizes, failures, costs, and timing within each
release. Check deferred work before interpreting a zero-finding result.

An identity can have earlier matches outside the selection. An open finding
or recorded remediation state cannot establish accuracy or fix effectiveness.
For a comparison with labeled outcomes, see the
[Standard time budget experiment](https://github.com/openai/codex-security/blob/main/evals/standard-time-budget/README.md).

## Operation receipts

SDK `run`, `patch`, `validate`, and `generatePolicy` capture an `attempt_started`
receipt at invocation and one `attempt_finished` receipt on settlement. Local
initialization can delay start delivery; its occurrence time remains the original
invocation time. Inference preparation waits for that initialization.
CLI scans use the SDK path. Standalone CLI patch, validation, verification, and
patch-risk assessment also record native invocation starts and outcomes. Mock
scans and preflight-only calls are excluded. Policy generation emits its start to
observers immediately and buffers disk persistence until policy path validation
establishes all protected Git stores. Policy attempts rejected before that point
are observable only through `onTelemetry`; they do not create local state.
Finding workflows likewise defer persistence until explicit and saved artifact
paths have been protected. Their journal cannot write into either artifact tree,
including when the selected artifact directory occupies the journal path.
Standalone external validation providers skip native preparation. The SDK checks
knowledge input paths before saving their receipts. External providers with an
internal workflow ID remain observer-only because this path does not resolve
prior evidence locations. A deferred finding can belong to a completed attempt.
Each receipt has a schema version, stable event ID, random operation/attempt IDs,
occurrence and local observation times, command, surface, package version, and
resume status. Terminal receipts add duration, outcome, a bounded failure category,
and available numerical usage and result counts. Plugin version and configured
provider family are added once the runtime is known.

Scan receipts include [selected configuration fields](sdk.md#progress-and-cost).
After registration, terminal receipts include `scanId` and `registrationMs`.
Fresh scan terminals retain `attemptStartedAt`. On successful return,
`reportReadyMs` measures time from attempt start to artifact checks and
workbench completion. It is null on failure or cancellation and absent for
unresolved, cached or unmeasured returns. This measures the underlying scan.
It gives no guarantee about later CLI output, report quality or human review.
A failed return may leave artifacts on disk.

`budgetStop` records the limit, basis and observed amount that first exceeded
it. Subtract `limit` from `observed` for the overrun at detection. In-flight
work can increase the final subtotal.

`trustedAccessStatus` records an advisory tool result.
`nativeFailure` records the last recognized local parent-turn failure,
including policy refusals. It excludes direct Deep Scan and hosted failures.
A refusal alone cannot diagnose missing access.

`policyRefusalObserved` retains a recognized refusal across observed parent,
validation and post-scan turns, even when the scan returns a report. A false
value only describes the turns observed. Synthetic completions alone leave
the field absent. Older `nativeFailure: "policy_refusal"` receipts also count
as evidence.

`summarizeOperationTelemetry` returns `scans.reports` and
`scans.policyRefusals` by logical operation, including failures before
registration. Its `patches` counts non-cached attempts by structured
`patchStatus` (`verified`, `no_change`, `blocked` or `failed`) and separately
by `patchApplied`. The latter records whether the CLI observed a working-tree
change. The SDK can return a status without observing file changes, and a
literal CLI patch can observe changes without a structured status. Missing
evidence counts as `unknown`. Process success alone establishes neither.
These fields contain no file names, patch contents or refusal text.

`measurement.observedRuntime` groups client-reported models, providers,
efforts, and Cyber programs by parent and workers. Request usage records
take precedence over turn context for the model. The sets cannot establish
which settings ran together or what treatment the server applied.

Before exporting aggregates or receipts, obtain consent for the host's
collection. Native analytics consent is separate. Bucket numeric limits
and omit correlation IDs from metric labels.

The terminal receipt embeds the last SDK measurement with its own `observedAt`
and available `coverageScope`. Saved workbench accounting may reconcile later
native evidence; terminal snapshots are not backfilled.

The outcome is `completed`, `failed`, `canceled`, or `unresolved`. A hosted
submission with unknown acceptance is unresolved. A start without a terminal
receipt, including process loss, also remains unresolved when summarized.
If a spending limit ends a scan with an error, the outcome is `failed` and
the failure category is `budget`, including when the scan was resumed.
Completion describes operation execution; finding counts do not measure accuracy.
A terminal `reusedResult: true` identifies a cached workflow return. The summary
includes cached calls in `attempts`, `outcomes`, `durationMs`, and
`reusedAttempts`. It excludes them from `operations`, `successfulOperations`,
usage coverage, tokens, and cost. Exclude them from finding yield as well. Replaying
older journals with this summary can reduce operation counts. Receipts without
the reuse field remain eligible because their reuse status is unknown.
Completed scans report the finding count and whether the scan
manifest records completion. When the scan reports how many review items it
deferred, the terminal receipt includes `deferredCount`, including zero. A
missing count means the number is unknown. Older receipts can also contain
model-reported reviewed surface and deferred counts.

After a workflow registers a scan, retries and cached returns look up its
operation ID from the saved scan binding. Each call gets a new attempt ID.
The start observer waits for this lookup so it sees the same identity as the
journal. A fresh retry has its own usage scope. Only a native scan resume
continues the saved usage scope. Missing or corrupt bindings cannot establish
continuity. Earlier workflow receipts may count multiple operations for one
scan and cannot be merged from the receipts alone.

Native validation retries within a workflow share an operation ID for the
same review and evidence destination. A different finding, changed source or
settings, or a different explicit destination starts a separate operation.
Each call keeps its own attempt ID and usage scope. The start observer waits
for review lookup. Calls rejected before lookup have no confirmed review
identity. Earlier versions could count a cached return as another successful
operation. Local bindings contain opaque IDs and are removed with the journal.

Resuming a saved scan keeps its operation ID but creates a new attempt ID.
`usageScopeId` identifies cumulative accounting across those attempts. Do not sum
resumed cumulative receipts. The supplied summary takes the maximum observed cost
per usage scope. When a scope contains only resumed attempts, its usage may
overlap earlier work. The summary excludes that scope from observed cost and
tokens and leaves both totals unknown. Each valid estimate still counts toward
`pricedAttempts`. Include the initial attempt when
filtering journals. Separate retry scans have separate scopes.

`observedTokens` sums the largest valid input plus output token count in
each usage scope, including partial measurements. Cached input and reasoning
tokens are already included. `totalTokens` is `null` if there is no new work
or any new attempt lacks complete token counts. Missing prices do not hide
known usage. Both fields are `null` if the sum exceeds the safe integer range.

Use `totalEstimatedCostUsd` for the estimated total. It is `null` if there is no
new work or any non-reused attempt lacks complete usage or a price. A failed or
canceled attempt with a complete estimate still counts. `observedCostUsd` is the
subtotal of available estimates and can be zero even when the total is unknown.
Neither field reports actual billed charges.

Pass the Codex Security state directory as the first argument to this script.
Use `CODEX_SECURITY_STATE_DIR` if you set it, or the default
`$CODEX_HOME/state/plugins/codex-security`. The reader looks for `telemetry/`
inside that directory.

```ts
import {
  readOperationTelemetry,
  summarizeOperationTelemetry,
} from "@openai/codex-security";

const stateDirectory = process.argv[2];
if (!stateDirectory)
  throw new Error("Pass the Codex Security state directory.");
const { events, parseFailures } = await readOperationTelemetry(stateDirectory);
const summary = summarizeOperationTelemetry(events);
console.log({ ...summary, parseFailures });
```

The reader reports corrupt or truncated records separately from usable receipts.
This includes starts with terminal fields and terminal records with invalid
durations. An invalid estimate leaves the attempt unpriced. A valid start
without a usable terminal remains unresolved. The summary skips invalid
records before deduplicating event IDs and counts attempts and operations
separately. It reports usage coverage and priced-attempt counts alongside
observed cost. Duration samples can be pooled into histograms or
percentiles; do not average percentiles from separate groups.

`onTelemetry` is an optional SDK observer for these same receipts. An observer
cannot delay or fail a scan. It is not an acknowledgement from a remote collector.
A host needing delivery across restarts should replay the local journal, dedupe
by event ID, and checkpoint only after its collector acknowledges acceptance.
Ingestion should add its own timestamp while preserving `occurredAt`.
Journal write failures reach the warning observer; receipt collection counters
describe local persistence only. They do not claim remote acceptance.

Track collector pending, accepted, retried, dropped/expired, duplicate, and late
records at the integration that owns delivery. Reconcile emitted event IDs against
accepted IDs there. Local tests exercise failed writes, replay, duplicate
terminals, corrupt tails, and unclosed attempts; they do not establish a
production collector's loss rate.

## Usage and completeness

Use `onMeasurement` on your SDK client to see usage during a scan of your checkout:

```ts
await security.run(repository, {
  onMeasurement(measurement) {
    // usage and cost may be null; partial values are observed subtotals.
    console.log(measurement.usage, measurement.cost, measurement.coverage);
  },
});
```

The observation contains `usage`, `cost`, `coverage`, `observedAt`, measured
`threadCount`, and `missingThreadCount`. Coverage is `complete`, `partial`, or
`unavailable`. An incompletely measured thread can contribute to both thread
counts. An interrupted turn can leave usage partial even with zero missing
threads. Its `turn_interrupted` warning persists after later successful turns.
Complete coverage means all discovered threads are accounted for;
descendants absent from native metadata and worker receipts cannot be detected.
A newly discovered worker can change complete usage to partial. The
dashboard updates the qualifier and clears unavailable values. If coverage
remains partial, the CLI scan summary labels the observed token count and
any displayed cost estimate as partial. The full totals remain unknown.
The `onUsage` and `onCost` observers still report only complete totals.
Budget enforcement still uses known spending subtotals.

Token coverage and price availability are independent. The component dashboard
marks a subtotal as partial when a component has no price. Use the latest
`onMeasurement` observation for comparisons that require complete coverage.
An earlier `onUsage` callback can become stale when a worker is discovered.

Coverage applies to the tracked scan threads, including optional owner evidence
recorded during the scan. Automatic owner reports validate that evidence without
additional model calls. Standalone owner suggestions, finding comparisons, and
severity-review helpers do not contribute usage to these scan/component subtotals.

A turn with usage for three of four requests can still show
`coverage: "complete"` if the recorded thread total matches those three
receipts. Session records alone cannot reveal the missing response.

If the final session read fails during a scan without a cost limit, the scan
can still complete. `ScanResult.cost` and `turnResult.usage` are null because
the parent thread alone cannot establish the total. Check `onMeasurement`
for any observed subtotal.

When available, `coverageScope` identifies every discovered thread and worker
attempt, including missing measurements. Saved reconciliation clears a known gap
only when newer complete evidence covers that entire scope. A newer observation
that does not encompass the retained scope leaves the maximum reported subtotal
partial, even when both observations individually report complete. The
`usage_scope_incomplete` warning identifies these unreconciled scope totals;
later encompassing complete evidence clears that uncertainty. Reconciliation
retains the union of known identities and the largest reported missing-thread
count. Overlapping aggregates cannot establish an exact combined missing-thread
count. Legacy observations without a scope cannot prove that their gaps were
resolved.
These identities belong in local records, not metric labels.

Saved success, failure, and cancellation records retain numerical usage even
without a model price. Repeated terminal updates reconcile late observations
without changing the saved outcome or summing overlapping receipts. Component
and bulk receipts also keep failed/canceled usage. When a bulk attempt fails
with partial usage, `measurement.cost` retains the observed estimate and the
receipt omits top-level `cost`. Observed overruns still count against the
invocation budget. Legacy receipt status values
are preserved; their additive `outcome` distinguishes cancellation.
When component usage is partial, read the observed subtotal from
`measurement.cost` in `summary.json`. The component omits its top-level `cost`
when it cannot report a complete estimate.
Bulk recovery of an already sealed scan copies the saved `usage` object with its
original source, observation time, coverage, and scope into the receipt without
creating a new inference attempt or live measurement.

Both live and saved collectors read plain and compressed rollouts. Deep workers
persist a receipt per attempt before validating their output, including failed
and canceled attempts. These receipts live under
`codex-home/worker-usage/<scanId>/` in the host's Codex Security state directory,
with the scan and worker permission profiles protecting the host-managed store.
Collectors bind receipts to the selected scan and attempt; model-authored scan
artifacts cannot introduce usage totals or authorize reading another session.
Worker receipts remain local runtime state, subject to the host's retention and
deletion policy. A comparison succeeds when its response reader accepts the
output. An uncertain decision can be valid. Rejected responses retain their
usage, and discovery can continue with separate findings and a limitation.
Older workers could report success before the comparison reader ran.
The pinned native CLI reports cumulative thread usage at
turn completion. Receipts mark this as `usageScope: "thread_cumulative"`:
resumed attempts on the same thread are reconciled by maximum, then compared
with the native thread total by maximum, preserving whole cumulative snapshots.
Separate threads are summed. Missing native evidence
keeps worker fallback usage partial, including when the native state database is
unavailable.

Missing cache-write usage is represented with
`cache_write_input_tokens_reported: false` in SDK token usage and
`cacheWriteInputTokensReported: false` in saved usage. Its numeric zero is a
placeholder. When there is no uncached input, writes must be zero. Otherwise
the SDK and workers treat defaulted cache-write zeroes without field-presence
evidence as unknown. A matching native rollout
can resolve this uncertainty. Known total usage remains usable. Cost is an
estimate with its existing price provenance and uncertainty, not a billing total.
Late saved usage can exceed an earlier supplied price estimate; the warning
`cost_estimate_covers_earlier_usage` identifies that cost subtotal.

Embedding batch usage is observed separately through `onEmbeddingUsage`. Provider
input tokens can be unknown; local token estimates do not replace a missing
provider receipt. Publication telemetry uses existing publication results and
receipts, with destination family, duration, outcome, and counts. An upsert
acknowledgement does not establish whether a finding was newly created or reused;
those counts remain unknown when the integration cannot distinguish them.
Count one publication attempt per `attemptId`. A partial and a final receipt,
the returned result, and the observer can describe the same attempt. Use the
final snapshot and keep indeterminate mutations separate from confirmed failures.
After an interruption, reconcile any retained handoff before retrying, even
if the attempt is marked failed or canceled.

## Reporting and data selection

Routine operation telemetry contains no source, prompts, model output, finding
text, paths, repository URLs, account IDs, raw exceptions, or full configuration.
This field selection does not redact or change existing diagnostic text.

Use bounded dimensions such as command, surface, scan mode, worker role, outcome,
and provider family. Keep correlation IDs out of metric labels. Report the
population, sample count, missingness, and relevant version/workload cohorts with
every comparison:

- Reliability: terminal outcomes per eligible attempt, unresolved rate, and
  eventual operation success separately.
- Performance: attempt duration distributions, separating cancellation and
  incomplete work.
- Cost: all observed usage scopes, including failed attempts, divided by useful
  completed outcomes; show partial-usage and unknown-price rates alongside.
- Caching: cache-read/write shares only where the required breakdown is observed.
- Worker efficiency: attempts, retries, duration, usage coverage, and accepted
  output by role.
- Quality: reviewed true-positive share among adjudicated findings, with review
  coverage. Unreviewed findings are unknown. Publication and patch outcomes are
  separate signals.

The latest closed false positives used as scan context are a selected sample,
not a false-positive-rate denominator. Recall requires held-out labeled
evaluations or independent representative review; production finding counts
cannot establish it.
