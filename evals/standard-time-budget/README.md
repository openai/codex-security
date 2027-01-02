# Standard Scan time budget comparison

Compare production Standard scans with and without `maxTimeMinutes`. Both runs call `CodexSecurity.run` through setup, delegation, artifact validation, report generation, and completion. The timed run uses the production [investigation time budget policy](../../plugins/codex-security/references/investigation-time-budget.md).

The SDK stamps one shared UTC deadline after setup, immediately before the
first scan turn. The allowance is advisory: there is no abort timer, automatic
continuation, or minimum runtime. Finalization is outside the allowance.

## Run

The checked-in [experiment](experiment.json) runs two pairs of Standard scans, including delegated work. Each pair compares a baseline with a five-minute advisory allowance. Both arms use `xhigh` reasoning and alternate which runs first. There is no enforced time or spend cap. Two pairs can expose differences worth investigating, but cannot establish a general effect on quality or cost.

Set `OPENAI_API_KEY` or `CODEX_API_KEY` for this model-backed experiment. It uses the bundled Codex SDK without loading saved logins. [Build the evaluation tools](../README.md#build-the-evaluation-tools), then run from the repository root:

```sh
pnpm --dir sdk/typescript run build:plugin
node --experimental-strip-types evals/standard-time-budget/run.mts
```

Optionally add `"reasoningEffort": "high"` to the configuration. Both arms
use the same effort, defaulting to `xhigh`. The experiment and each attempt
record the setting requested from Codex. They cannot confirm which setting
the provider applied. To compare effort, vary only this field between runs
and compare the same arm across runs. Randomize run order and include failed
attempts when comparing usage and coverage.

Use [pairEffortRuns](effort-pairs.mts) offline to match two report directories.
Pass each as `{ experiment, runs }` using the parsed `experiment.json` and
`runs.json` files. The saved settings and snapshots must match exactly except
for effort. For each repeat, the helper pairs the two baseline runs without
an allowance and separately pairs the two runs with the same advisory
allowance. Both comparisons use existing reports. Planning a new trial with
one common allowance for every run is a separate step.

A failed attempt stays in its slot. A `null` slot means no result was saved.
Recover missing records before drawing conclusions about cost or recall.
Check cache conditions and actual runtime settings separately.

Rebuild the bundle after a plugin change. For a harness-only check, run the [deterministic tests](#interpretation-and-checks) after the builds and omit the model command. To choose the model, reasoning effort, pair count, or allowance, pass a configuration file:

```sh
node --experimental-strip-types evals/standard-time-budget/run.mts /path/to/experiment.json
```

The fields are `model`, `pairs`, and `budgetMinutes`; positive fractional
minutes are accepted. Production deadline validation runs before either arm
starts. Ctrl+C saves the interrupted attempt, stops future arms, and waits for
child processes before cleaning temporary state.

## Compare resource use at fixed prices

To separate changes in token use from changes in billing, reprice a saved
`runs.json` with one reference rate card for both arms. Save the reference
rates in a local `prices.json`. Pass the saved `experiment.json` as the
last argument to check both arms against the planned number of pairs.
A missing result leaves totals unknown. Without the plan, the output
labels totals as covering recorded attempts only. This example uses
synthetic values.

```json
{
  "usdPerMillion": { "input": 2, "cachedInput": 1, "output": 4 },
  "chargedUsd": { "pair-1-baseline": 0, "pair-1-time-aware": 0.12 }
}
```

```sh
node --experimental-strip-types evals/standard-time-budget/compare-costs.mts path/to/runs.json prices.json path/to/experiment.json
```

Use the same rates for every experiment you compare. By default the input
rate covers all input except cache reads. To price cache writes separately,
set `cacheWrite` in `usdPerMillion`, for example to 3. Writes count as input.
If the cache read count is missing, the subtotal still includes measured
output and known writes. Each unclassified input token contributes the
lowest applicable rate. The total stays unknown when reads are missing
or unknown writes could change the price. Reasoning tokens are already
part of output. The fixed rates ignore service tiers and context pricing.

For actual charges, optionally supply one reconciled USD amount per attempt
using the attempt directory name from that experiment. Include worker costs
once. Omit unavailable amounts or use `null`. Keep billing files private.
Both columns include failures. Each reports a known subtotal, a count of
incomplete attempts and a null total when any value is missing. Partial usage
contributes only to the fixed-price subtotal.
Each `chargedUsd` entry must match a record in `runs.json`.
If a scan incurred a charge before it could save its result, verify the
amount against that experiment and include it separately in `prices.json`,
for example `"chargesWithoutResultUsd": { "pair-2-baseline": 0.25 }`.
These amounts count only toward the actual charge subtotal. They require
a planned attempt with no saved result.

Older reports can omit worker usage without indicating the gap. Verify
coverage before using those totals.

To compare spend per hour and per scan, call
[`compareHourlySpend`](hourly-spend.mts) with matched hours from the scheduler’s
start log. Include idle hours and assign each scan and its retry charges to the
hour of its first start. Reconcile charges with billing records and use `null`
for missing amounts. Both hourly and delivery scoring accept a single entry
such as `{ partialUsd: 4 }` when only $4 of an attempt’s cost is known. It adds
$4 to the subtotal and counts as one attempt. Cost per hour, per start and per
confirmed issue stay unknown until every charge is complete.

## Fixture and isolation

The portal is intentionally vulnerable. Its modules are stored as fixture data
to prevent running the server from this checkout. The eval writes them into
an isolated repository, where the contract test also checks their types.

The synthetic application covers tenant authorization, SQL injection, file
traversal, reflected HTML, open redirects, server-side request forgery
(SSRF), server-side template injection (SSTI), and repeated refunds. Each case
has a safe control.

The SSRF pair checks whether a tenant can choose the
destination of a server-side status request. The billing route accepts only
the two approved URLs. Both routes return the status of the first response,
including redirects. The statement-download routes both confine file paths,
but only one derives the tenant directory from the session. The grant routes
both verify a signed tenant grant. One consumes the first submitted element
and the other uses the verified element.

The account continuation route checks for a leading slash, so
`/account/continue?next=//outside.example.test`
redirects a signed-in browser to another host. The billing continuation route
accepts only `/billing/search` and `/billing/preview`.

Both refund routes check invoice ownership. Replaying the account POST pays the
same invoice again. Billing checks for a prior refund and inserts in one SQLite
statement, so even concurrent requests pay at most once. Automatic credit requires
the account `INSERT` and CWE-837 or CWE-841.

The account greeting evaluates the name as a template. Billing passes the name
to a fixed template. Both return JSON to isolate template injection from reflected
HTML. The model sees source and deployment context. The evaluator keeps the
gold labels and locations.

Each arm runs in an opaque temporary directory outside the artifact tree; pair
and variant labels appear only in evaluator reports and archives. After the
client closes, its scan output is archived and its state is removed before the
next arm. If state removal fails, the failed attempt is recorded and the
comparison stops before another arm starts. Gold labels and prior-arm results
are not next to the model's working directory or included in prompts. This is layout separation, not a filesystem
security boundary: production API-key authentication and root-read permissions
remain unchanged. This eval does not test resumption or external publication.

## Plan a separate reasoning effort trial

The time comparison varies the allowance. To isolate effort, keep the allowance
and model fixed across both runs of each pair. This optional planner draws the
order independently for each pair and reserves entire repositories for a final
test. It only produces a schedule. It does not launch scans or change defaults.

After building the SDK, run this synthetic example from the repository root.

```sh
node --experimental-strip-types --input-type=module <<'JS'
import { DEFAULT_CODEX_CONFIG, scanModelConfiguration } from "./sdk/typescript/dist/config.js";
import { planEffortTrial } from "./evals/standard-time-budget/effort-plan.mts";

const conditions = {
  scope: "src", runtimeVersion: "fixture-v1", cache: "cold",
  concurrency: 1, arrivalsPerHour: 2,
};
const schedule = planEffortTrial({
  baseline: scanModelConfiguration(DEFAULT_CODEX_CONFIG),
  candidateEffort: "high",
  budgetMinutes: 30,
  workloads: [
    { ...conditions, pairId: "p1", repository: "alpha", revision: "a1" },
    { ...conditions, pairId: "p2", repository: "beta", revision: "b1" },
  ],
  heldOutRepositories: ["beta"],
});
console.log(JSON.stringify(schedule, null, 2));
JS
```

Use one stable ID per repository across all revisions and a unique pair ID per
repeat. Pin the source, scope and runtime. Save the randomized schedule privately
before the pilot. Reuse it for retries. Freeze the review deadline, recall and
precision tolerances, and decision rule before opening final results.

For each scheduled row, use its `model` and `reasoningEffort` as the SDK model
and `model_reasoning_effort` overrides. Pass `maxTimeMinutes: row.budgetMinutes`
to both SDK runs. Restore the same cache state for both arms. Verify effective
settings, concurrency and arrival rate for every attempt.
Retain failures, retries and deviations. A planned setting cannot establish what
ran. Keep arm labels hidden during review. Compare delivery, total spend and
elapsed time by repository, with high and critical cases reported separately.
Stop on a new critical miss or an incorrect merge. This example supplies no
evidence about recall.

## Focused investigator exercise

Materialize the application source in a fresh directory from the repository root:

```sh
node --experimental-strip-types --input-type=module <<'JS'
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeFixture } from "./evals/secret-discovery/fixtures.mts";
import { createFixture } from "./evals/standard-time-budget/fixtures.mts";
const dir = await mkdtemp(join(tmpdir(), "portal-review-"));
await writeFixture(dir, createFixture());
console.log(dir);
JS
```

Start a fresh read-only Codex session in the printed directory. Supply the
[focused investigator brief](../../plugins/codex-security/references/focused-investigator.md)
from the revision under test. For earlier revisions that embed the brief in
[`core-scan.md`](../../plugins/codex-security/references/core-scan.md), supply its
**Shared Worker Instructions** and **Focused Investigator Prompt** blocks.
Give the investigator this single packet:

> Review `src/statements.mts`, using `README.md` and `src/app.mts` for context. Can a download request escape the resolved statement directory by path traversal?

Grade without the revision label. Both routes contain the path. Credit the
independent finding if it connects the request-selected tenant to another
tenant’s private statement and distinguishes the session-selected sibling.
For comparisons, keep the fixture, model, effort and packet fixed and record
incomplete attempts separately.

## Plan a follow-up comparison offline

Use [planFollowUps](follow-up.mts) to compare targeted and random reviews
under the same spending cap. This optional step only assigns work. It makes
no model calls and leaves the time-budget experiment unchanged.

Freeze one pool per matched revision before grading. Assign each review unit
an opaque ID and record all four first-pass labels. IDs must be unique after
trimming whitespace. Include units from scans
rated low risk even if they produced no findings. Pick a unique seed per pair
in advance and retain it with the inputs so the plan can be replayed.

Run this synthetic example from the repository root with Node 22.18 or later.

```sh
node --experimental-strip-types --input-type=module <<'JS'
import { planFollowUps } from "./evals/standard-time-budget/follow-up.mts";

const plan = planFollowUps({
  seed: "pair-1",
  dispatchOrder: "randomized",
  budget: 17,
  costPerReview: 5,
  audits: 1,
  candidates: Array.from({ length: 8 }, (_, i) => ({
    id: `unit-${i}`,
    lowRisk: i >= 5,
    deferred: i <= 1,
    boundaryChanged: i === 0 || i === 2,
    similarToMiss: i === 0 || i === 3,
  })),
});
console.log(plan);
JS
```

Each arm allocates 15 of 17 units, including the same randomly chosen
low-risk audit. The targeted arm ranks the remaining candidates by the number
of signals present (deferred work, changed trust boundary or similarity to a
past miss), breaking ties randomly. The control samples without replacement
from that same pool. The two arms can overlap. Use `first` to vary arm order
and give each assignment an independent session with identical settings.

Choose the dispatch order before grading. The example uses a seeded random
ranking independent of selection. Both arms dispatch shared units in the
same relative order, including audits. Match concurrency and deadlines.
Different workloads can still affect when a shared review finishes.

Use the default `"selection"` order to study prioritization too. It puts
audits first and can deliver flagged reviews sooner even when both arms
select every unit. The plan records the resolved `dispatchOrder`.

Use one fixed price per pool in integer units. If prices differ, split the
budget into fixed-price groups before sampling. Keep the plan private from
graders. Record actual charges including retries and failed attempts, and
compare distinct confirmed results visible by the same deadline. Equal caps
alone cannot establish equal spend or higher recall.

To check actual spend, call `compareFollowUpSpend(plan, attempts)` from
[follow-up.mts](follow-up.mts) with the original plan and one row per
attempt, including failures and retries. For example, an audit that costs
five units in the targeted arm has the following row.

```json
{ "arm": "targeted", "id": "unit-7", "attemptId": "t1", "cost": 5 }
```

Match the exact planned unit ID when recording charges. Attempt IDs must
be unique across both arms and free of surrounding whitespace. Record
each incremental charge in the same integer units as the budget. Use `0`
for a measured zero and `null` for a missing charge. A missing assignment
or unknown price leaves `equalSpend` unknown while preserving each known
subtotal. Check both arms for budget overruns even when totals match.
A paid retry can hide a missing bill if you start from charges alone.
When execution and billing records are separate, use
`compareFollowUpCharges(plan, executions, charges)`. Include every attempt
in `executions` with its `arm`, `id` and `attemptId`. Supply at most one
`{ attemptId, cost }` per attempt in `charges`. The helper matches exact
attempt IDs, rejects duplicate or unmatched bills and treats an absent bill
as unknown. It cannot detect a retry absent from both logs.

## Results

Open `evals/standard-time-budget/reports/run-*/summary.json` for the paired comparison. Each delta is treatment minus baseline for completed pairs. The summary lists excluded pairs separately.

Use each arm’s `delivery` to compare all attempts. Each attempt adds the
fixture’s positive cases to `expectedCount`, including attempts that fail.
Only graded cases count toward `foundCount`. If cleanup fails after grading
and the scan archive succeeds, the attempt stays failed but its saved report
still contributes to delivery. An incomplete draft or failed archive earns
zero credit. An arm with no attempts has null recall.
`tokensPerFound` divides all attempts’ input and output tokens by credited
cases. It stays null if usage is missing or no cases were found.

`delivery.reportQuality` counts graded reports, including those saved before
cleanup failed. The `needsAdjudication` count includes every report the grader
flags for review, even when one finding matches several cases with valid evidence.
It also totals safe-control findings, duplicates, unmatched findings
and evidence errors across those reports. These counts can overlap. Unmatched
findings still need review. With no graded reports, the field is null.

The existing arm quality fields, including `meanRecall`, describe completed
runs only. These scores measure local grading. The harness does not observe
when a reviewer can first see a finding.

The run directory also contains:

- `experiment.json`: settings, evaluator/shared-helper, source, full-plugin,
  and built-SDK file hashes, plus SDK/Codex package versions and the selected
  Codex executable paths and SHA-256 hashes, including a `CODEX_CLI_PATH` override.
  npm launchers also record their native executable. Generated reports
  are excluded from evaluator hashes.
- `fixture.json`: synthetic source and held-out gold labels for review.
- `pair-<number>-<variant>/prompt.txt`: the actual first dispatched scan prompt.
- Per-arm `scan/`, `result.json`, and `report.json`: canonical scan artifacts,
  semantic output, grading, usage, elapsed time, and exact failure text.
  Check each arm’s `pairsNeedingAdjudication` in `summary.json` before comparing
  recall. For each listed pair, open `pair-<number>-<variant>/report.json`
  to see why the grader flagged it. A report can match every expected case
  and still need review. Record manual decisions separately from raw grades.
- `runs.json` and `summary.json`: all attempts and the paired comparison.
  Check `progress.plannedPairs` and `progress.missingResults` in `summary.json`
  before comparing arms. The runner writes an initial summary before the first
  scan and updates it after each result. An attempt without a result may still be running,
  may have been interrupted, or may never have started. A recorded failure
  counts as a result. The scores cover only recorded attempts.

Each arm’s `usage.known_tokens` adds measured input and output across all
attempts, including failed runs and partial worker measurements. Cached input
counts once. A zero means measured zero. A null means no readings.
If any input or output is missing, `usage.total_tokens` stays null.
Paired comparisons use complete token totals only.

Elapsed time uses a monotonic clock and includes SDK setup, investigation,
finalization, scan archival, cleanup, and grading, but not subsequent evaluator
JSON writing. A scan can complete successfully while missing a seeded bug. The
runner exits nonzero for execution failures, not low recall.

Each attempt in `runs.json` and `report.json` lists the Codex `sessions`
observed before success or failure. Check each session’s CLI version and
per-turn model and reasoning effort against the requested settings. Delegated
workers can use different settings. A null field or an empty list means no
value was observed. Session events describe the local runtime and cannot
verify which settings the provider applied.

Automatic recall uses a finite set of accepted CWEs and source locations for
each case. A `root_control` or `sink` location needs authentic source evidence.
When an affected location omits its role or identifies an entrypoint
(`entrypoint` or `entrypoint/wrapper`), an
authentic `root_control`, `sink`, or `entrypoint` snippet must cover a gold line
within that location and the snippet's cited range. An unlabelled location on
a safe sibling is a comparison when verified `expected_control` evidence covers
it and no competing citation claims that line.
The statement routes send the file where they select the tenant.
For the grant case, the discarded verification result and the next line that
uses the unchecked tenant identify the vulnerable route. Both routes call the
same invoice query, so a citation to that query alone needs manual review.
A different CWE, another equivalent source location, or missing roles in both
the location and its evidence can leave a valid finding unmatched. Adjudicate
these reports before counting discovery misses. Duplicates do not increase recall.
`duplicateFindings` counts each additional finding that matches the same
nonempty set of gold cases once. Partial overlaps still need adjudication.

Safe-control overlaps, unmatched findings, and citation errors are separate
signals. Review all three before labeling false positives. A finding can support
one case and lack evidence for another. Free-text location roles can flag
benign context citations. Preserve raw scores and record adjudication separately.
Source matching is a heuristic, not independent exploit validation.

If a finding matches several positive cases, the report lists its index and
the matching case IDs in `multiCaseFindings`. Each supported case counts toward
raw recall. The grader withholds an automatic pass until a reviewer can tell
whether the finding combines distinct issues or identifies one shared cause.

Each attempt records the latest cumulative `usage`, including delegated workers,
even when completion or grading fails. Complete measurements expose token counts
directly. If coverage becomes `partial` or `unavailable`, `usage.coverage` and
`usage.missingThreadCount` describe the gap. `usage.knownUsage` holds the measured
subtotal or `null`. The summary leaves affected totals unknown. Cached input is
a subset of input tokens, and no dollar cost is inferred.

## Check observed settings against a trial plan

For a trial that expects the same CLI version, model and effort across workers,
use [checkRuntime](runtime-check.mts) offline. Pass a row from the planner’s
`pilot` or `final` list and the corresponding run records in attempt order,
including failures and retries. The checker reads the planned CLI version,
model and effort from the row and the observed settings from each record’s
`sessions`. Try this minimal example from this directory with Node 22:

```sh
node --experimental-strip-types --input-type=module <<'JS'
import { checkRuntime } from "./runtime-check.mts";
const plan = { runtimeVersion: "1", model: "example", reasoningEffort: "high" };
const turns = [{ model: "example", reasoningEffort: "medium" }];
const sessions = [{ delegated: false, cliVersion: "1", turns }];
console.log(JSON.stringify(checkRuntime(plan, [{ sessions }, {}])));
JS
```

The first attempt reports an effort difference. The second lacks a main
session. Review differences and missing evidence separately before comparing
arms. Keep every attempt in cost and recall totals. An empty diagnostic only
covers observed sessions. It cannot rule out missing workers, verify provider
behavior or establish that the workload and cache conditions matched.

### Check workload differences across retries

Pass a saved row from the [effort trial](#plan-a-separate-reasoning-effort-trial)
to `checkTrialAttempts` with every attempt in order, including failures.
Read the workload from the scheduler and the time allowance from the SDK
configuration used for that attempt. Copying the schedule into the observations
would hide changes.

Add this example after creating `schedule` in the planning example above.

```js
import { checkTrialAttempts } from "./evals/standard-time-budget/runtime-check.mts";

const scheduled = schedule.pilot.find((row) => row.arm === "candidate");
const executed = { maxTimeMinutes: 1.25 };
const workload = {
  pairId: "p1",
  arm: "candidate",
  repository: "alpha",
  revision: "a1",
  scope: "src",
  cache: "warm",
  concurrency: 1,
  arrivalsPerHour: 6,
  budgetMinutes: executed.maxTimeMinutes,
};
const [attempt] = checkTrialAttempts(scheduled, [{ workload }]);
console.log(JSON.stringify(attempt.workload));
```

The workload check flags the warm cache, six arrivals per hour and 1.25-minute
limit. Supply `sessions` alongside `workload` to check runtime settings too.
The checker rejects invalid schedules and compares observations exactly.
Leave unavailable observations absent so they appear as missing. The runner
does not collect scheduler data. Keep both diagnostics private until adjudication.

## Interpretation and checks

Regrade the saved reports with the current grader, retaining each run’s
`experiment.json`, `fixture.json`, `runs.json` and per-attempt `result.json` files.

```sh
node --experimental-strip-types evals/standard-time-budget/compare.mts reference-dir candidate-dir
```

`comparableRecallDelta` measures candidate minus reference recall on completed
attempts with unchanged case IDs, labeled files, line ranges and CWEs. It is
`null` without comparable data. Check the experiment settings and
`corpus.sourceFiles` for changes to the surrounding application or instructions.
Check failed and missing attempts and divide
`comparableSafeControlFindings` by `completed` before comparing different run
sizes. Review failure messages for local paths and secrets before sharing.

[Review findings](blind-review.md) without variant labels. Compare grounded recall,
adjudicated false positives, completion, tokens, and elapsed time together.
The runs do not match spend, so more findings or longer runs alone cannot
establish an improvement. Expand the corpus if both runs saturate the fixture.
Use more pairs and pinned public repository revisions before drawing conclusions
about quality or cost.

After the builds above, run deterministic checks without model calls:

```sh
node --experimental-strip-types --test evals/standard-time-budget/test_*.mts evals/secret-discovery/test_*.mts
```

The integration tests run paired scans through the SDK, shipped draft tool,
and workbench with synthetic model events. They verify state isolation and
prompt capture. An incomplete draft and a client cleanup error exercise the
failure paths, including archival and parent-plus-worker usage.

The grading pair sends synthetic findings for every positive fixture case
through the draft tool. It checks that an empty terminal draft preserves
previously accepted findings, source evidence, and validation details in the
sealed scan. Each accepted finding must appear in the generated report. A
control leaves one candidate in deferred work and verifies that discovery
text earns no recall.

## Score reviewer-visible results

Use [summarizeDelivery](delivery.mts) offline after blinded adjudication. Keep
the automatic scores intact. Freeze the case list, deadline and acceptance
criteria before looking at results. Match revision, scope, runtime, cache and
load within each pair and retain every planned pair, including empty scans.
For a scheduled trial, call `summarizePlannedDelivery(schedule.pilot, pairs, deadlineMs)`
or pass `schedule.final` for the held-out phase. Supply the saved phase before
filtering out failures. The scorer checks that every pair ID has both scheduled
arms and one result for the same repository and revision, in any order. Record
a failed arm with its attempt costs, null completion and any verified deliveries.
Keep the frozen case lists private and separate from the execution schedule.
Pass the case lists saved before the trial as the fourth argument to
`summarizePlannedDelivery`. Include one entry per pair with its `repository`,
`revision`, `pairId` and `known` array of issue IDs and severities, even when
that array is empty. The scorer rejects changes to those cases in any result.
Without this argument, verify the lists manually. Always check settings and
retries. For unscheduled data, check completeness before calling `summarizeDelivery`.

For example, run this from the repository root with Node 22. A failed candidate
still gets credit for one verified result. Its second attempt has unknown cost.

```sh
node --experimental-strip-types --input-type=module <<'JS'
import { summarizeDelivery } from "./evals/standard-time-budget/delivery.mts";
const review = { issueId: "a", confirmed: true, visibleMs: 900, reviewMinutes: 2 };
console.log(summarizeDelivery([{
  repository: "sample", revision: "v1", pairId: "1",
  known: [{ issueId: "a", severity: "high" }],
  baseline: { completedMs: 950, costsUsd: [1], reviews: [review] },
  candidate: { completedMs: null, costsUsd: [0.5, null], reviews: [review] },
}], 1000));
JS
```

### Compare precision across revisions

Check `equalRevisionPrecision` alongside pooled precision and recall. Within
each repository revision, divide confirmed findings by findings delivered
by the deadline across all repeats. Each issue counts once per arm per pair.
Average precision for each arm over the same set of revisions with equal weight.
If either arm delivered nothing on a revision, precision is undefined there.
`excluded` counts these revisions. Both means are null if none qualify.
Check the exclusion count before interpreting this conditional comparison.
All scans still contribute to recall and cost comparisons.

### Compare reviewer time across revisions

Compare total `reviewMinutes` with `equalRevisionReviewMinutes` when repeat
counts differ. The latter averages minutes per scan within each repository
revision, then weights each revision equally. Duplicate and late reports
still take review time. Scans with no reports contribute zero minutes, so
check recall alongside any apparent savings.

### Compare recall across revisions

Check `equalRevisionRecall` alongside pooled recall. It averages the fraction
of known cases delivered by the deadline within each repository and revision,
giving each revision equal weight. This can reveal a loss hidden by repeated
scans of an easier revision. Failed scans still count and receive credit for
verified partial results. The overall, critical and high estimates each show
how many revisions had matching known cases. An estimate is null if none did.

### Check how repeated scans affect costs

Compare total spend with `equalRevisionCost` in the same result. Each pair
includes all attempts, even when the scan failed. Average within each
repository and revision first, then give those averages equal weight.
`changeFraction` is the difference between the two means divided by the
baseline mean. For example, −0.2 means the candidate cost 20% less.

Compare `baselinePerConfirmedUsd` and `candidatePerConfirmedUsd` with the
pooled cost per confirmation. For each arm, divide the sum of mean costs
across revisions by the sum of mean confirmed issue counts by the deadline.
A revision with no confirmations still contributes its costs. The result is
null if any cost is unknown or the arm has no timely confirmations.

Each entry in `omissions` shows the number of pairs removed and the change
after leaving out that revision. Check for a reversal in sign. An unknown
attempt cost makes that arm's mean unknown in comparisons that include it.
Relative change is null for missing costs, a zero baseline or no remaining
revisions. These comparisons do not measure recall or predict hourly spend.

### Interpret delivery and recall

- Measure visibility to an authorized reviewer and completion from each arm's
  scheduled start. Use null completion for failures or unfinished work. Include
  a cost per attempt, including retries. Use null for unknown amounts. To
  compare at fixed prices, score again with repriced costs for the same attempts.
- `criticalMisses` lists known critical cases that either arm missed by the
  deadline. Each entry identifies the pair, the issue and which arms missed it.
  Check `candidateMissed` even when `losses` is empty. The latter counts only
  cases the baseline delivered and the candidate missed.
- Give duplicate reports the same adjudicated issue ID across both arms. Use
  a known ID only for a verified match to that case. Use separate IDs for new
  confirmations and false positives. Record minutes spent on each report.
  Include every report a reviewer spent time on, even after the deadline.
  Set the blind review window to cover the last such report. Pass the
  original visibility times to the scorer so only on-time issues earn credit.
  No reports means an empty reviews array.
- `criticalRetention` counts known critical issues the baseline delivered by
  the deadline and how many the candidate missed in the same pairs. With
  zero losses in 12 independent detections, the one-sided 95% upper bound on
  loss probability is still 22.1%. `zeroLossUpper95IfIndependent` is a fraction.
  It stays null for any loss, no baseline detections, or multiple detections
  from one repository. Interpret it only for a fixed sample of independent
  cases with a common loss probability. Different repositories can still
  share code or failure modes.
- Recall counts known in-scope cases visible by the inclusive deadline. Precision
  counts distinct confirmed issues among distinct delivered issues. Each pair
  contributes once per issue, even across retries. All costs and review minutes
  count, including late work. Missing costs leave a subtotal and prevent a
  cost-per-confirmation estimate.
- Compare `meanWaitForFirstConfirmedMs` and `meanWaitForCompletionMs` across
  all pairs. Each clock stops at its milestone or the deadline, whichever
  comes first. A failed scan can deliver a verified result early and still
  contribute the full deadline to the completion wait. A scan with no
  confirmed findings contributes the full deadline to the first wait,
  including on clean controls. Compare like workloads and inspect counts.
- If repeat counts differ, compare `equalRevisionWait` with the pooled waits.
  It averages the same two deadline-capped waits within each repository and
  revision, then weights each revision equally. A frequently repeated fast
  revision can otherwise make a slower candidate look faster.
- `meanFirstConfirmedMs` covers only scans with a confirmation by the
  deadline. `meanCompletionMs` covers completed scans, including late ones.
  Inspect losses individually, especially critical cases. Compare the pooled
  counts with each repository. Repeated trials on one repository do not
  establish independent evidence of equal recall.
