# Hosted scans (protocols v2 and v3)

Use v2 for Standard scans and [v3 for Deep scans](#deep-scans-v3).

## Standard scans (v2)

`codex-security scan --host` runs one Standard scan with your host’s executor
over newline-delimited JSON-RPC on stdin and stdout. The only optional flag is
`--diff REF`. The CLI does not log in, check for updates, run inference locally,
or fall back to another model.

For hosted patch generation and verification, use the separate
[hosted remediation API](hosted-remediation.md).

## Public executor API

Use the standalone `runHostedScan(input, { executor, signal, onEvent })`
function to run one hosted Standard scan. `CodexSecurity.run()` retains its local
scan behavior; it does not accept a hosted executor. The CLI command is a thin
JSON-RPC adapter around the same standalone function.

The CLI registers the scan, manages the plugin, checks the target, finalizes the
scan, generates the report, and validates sealed artifacts. The host authorizes
the run, freezes the checkout, executes the request, saves run state, handles
replay and reconciliation, and tracks usage and billing. It collects authoritative
usage before cleaning up execution state and saves accepted output separately
from inference. Findings ingestion and deduplication use that accepted output
independently. The CLI workbench stores scan state, not hosted-attempt replay
state.

In this TypeScript integration, `host` is your application's executor and
receipt store. Substitute your authorized model, checkout and frozen revision.

```ts
import { runHostedScan, type ScanExecutor } from "@openai/codex-security";

const executor: ScanExecutor = {
  async run(request, { signal, onEvent }) {
    // Persist the request identity before dispatch. Mount the matching plugin,
    // checkout, scan state and output directory in the remote executor.
    return await host.executeOnce(request, { signal, onEvent });
  },
};
const result = await runHostedScan(
  {
    version: 2,
    repository: "/workspace/repository",
    revision: "0123456789012345678901234567890123456789",
    scope: {
      paths: ["services/api", "services/web"],
      excludePaths: ["services/api/generated"],
    },
    outputDirectory: "/scan/output",
    stateDirectory: "/scan/state",
    model: "gpt-5.6-sol",
    reasoningEffort: "high",
    identity: {
      runId: "run-1",
      attemptId: "attempt-1",
      buildId: "runtime-build",
    },
  },
  {
    executor,
    onEvent(event) {
      console.error(event);
    },
  },
);

// These host methods are application code, outside the CLI.
await host.persistReceipt(result);
if (result.status === "completed") {
  // Verify identity, scope and sealed files. Check generated reports separately.
  await host.verifyAndAcceptArtifacts(result);
} else if (result.status === "acceptance_unknown") {
  // Look up the existing attempt/session; do not call runHostedScan again.
  await host.reconcileExecution(result.identity, result.execution);
}
// Failed and canceled receipts remain recorded but are not accepted
// completed scans. Persistence retries reuse this receipt without more inference.
```

The function creates and closes its scan client internally, reusing the ordinary
Standard scan lifecycle. By default it scans the entire repository. Use `scope`
for literal repository-relative folders/files or `baseRevision` for a committed
diff. Model settings come from the frozen input. Local profiles and other local
scan options are not accepted.

To supply grading rules, pass `severityRubric` with the Markdown text in
`markdown`, a positive integer `revision`, and the lowercase `sha256` digest of
the exact UTF-8 text, including any trailing newline. The SDK verifies the digest
before dispatch, includes the rubric in the model prompt, and echoes the snapshot
in `execution.run` and the terminal scan receipt. Omit the field to use the
existing Standard scan grading rules.

When a logical run spans multiple attempts, save the selected snapshot in the
host's durable run state before starting its first CLI process. Send that saved
snapshot with every subsequent attempt for the same run, including attempts in
a fresh checkout or container. A configuration change then applies to new runs.

`ScanExecutor.run` receives an AbortSignal and an optional `onEvent` observer for
`{type: "progress", progress}` or `{type: "activity", activity}` events. Progress
uses the existing `ScanProgress` type; activity uses `ScanActivity`. Progress may
include `reviewItems: { completed, total }` for saved reviews, counted separately
from files. Observer failures cannot stop execution. Aborting waits for the
executor to settle; the host must cancel remote work and return its recorded
outcome.

Preparation errors throw before execution. Execution and finalization return a
`HostedScanResult` receipt with status `completed`, `failed`,
`canceled`, or `acceptance_unknown`. The receipt retains the executor's outcome, session
identity, usage, message and structured error even if artifact finalization
fails. See [artifact verification](#artifact-verification) before accepting files.
The host decides whether to allow another invocation. Each starts a new scan.

Temporary runtime cleanup failures preserve the terminal receipt, including
its execution outcome, session identity, usage, and artifact receipts. They
are reported separately through `onEvent` as a failed message activity with
ID `runtime.cleanup` (a `scan.progress` notification over JSON-RPC). A cleanup
failure does not change the scan status or require another execution attempt.

## Wire contract

Send `{"jsonrpc":"2.0","id":"run","method":"run","params":...}` with the
parameters below. IDs are strings or safe integers from -9007199254740991 through
9007199254740991; send larger numeric identifiers as strings.

```json
{
  "version": 2,
  "repository": "/workspace/repository",
  "revision": "0123456789012345678901234567890123456789",
  "scope": {
    "paths": ["services/api", "services/web"],
    "excludePaths": ["services/api/generated"]
  },
  "outputDirectory": "/scan/output",
  "stateDirectory": "/scan/state",
  "model": "gpt-5.6-sol",
  "reasoningEffort": "high",
  "identity": {
    "runId": "example-run",
    "attemptId": "example-attempt",
    "buildId": "exact-runtime-build"
  }
}
```

For a committed diff, set `baseRevision` to the full base commit ID or run
`cs scan --diff origin/main --host`. The CLI resolves the ref in `repository`.
If both are supplied, they must identify the same commit. The checkout must be
clean and nonsparse at `revision`, the diff head. Both commits must be available
to the executor. Omit `scope` or use `{"paths":["."]}`. Exclusions are available
for repository scans. After preparation, `execution.run` and the terminal
receipt include the resolved `baseRevision`.
The CLI verifies both commits in the sealed diff.

Without a diff, omit `scope` or use `{"paths":["."]}` to scan the entire
repository. An empty list is invalid, and root cannot be combined with narrower
paths. Each entry names one literal repository-relative file or directory:
`app/[slug]/page.tsx` and `reports/a,b.ts` are not patterns or lists. Whitespace
is significant; `" service "` and `" "` do not select `"service"` or the
repository. An empty string is invalid.

The CLI uses its ordinary target resolver's filename semantics, then normalizes,
deduplicates, and sorts the paths without changing filename characters. Scope
paths must satisfy the output contract: valid UTF-8, no control characters or
backslashes, and no drive prefix such as `C:`. Preparation rejects incompatible
filenames before executor dispatch, including on POSIX where those files may
exist.

An optional `scope.excludePaths` array skips literal repository-relative files or
folders and their descendants. It defaults to no exclusions; exclusions take
precedence over inclusions and may name paths absent at the selected revision.
The CLI normalizes and deduplicates them, passes them to the executor, and
checks the completed manifest against the requested exclusions. Excluded files
remain readable as context, but findings located only in excluded paths are
removed. Hosts must support the added scope field before requesting exclusions;
requests without exclusions retain the previous scope shape.

Repository and path scans can start with local changes at the requested commit.
The manifest records a `git_worktree` target with the revision and snapshot
digest when those changes affect the snapshot. If files change during the scan,
the workbench saves a warning. The host can still receive a completed report
when HEAD matches the requested commit. Findings may reflect local edits.
Committed diff scans still require a clean checkout.

Every included path must exist at the frozen revision and resolve inside the
repository before execution. A missing path, including one that exists only in
the working tree, fails the whole request. Canonical path aliases are rejected
with an actionable correction. In v2, working-tree diffs, Deep, resume, mock, local
workflow and post-scan execution are unsupported in this API.

The CLI verifies HEAD before path existence, registers the scan with its bundled
workbench, and sends one `execution.run` request. Its JSON-RPC ID equals the
required `params.requestId`. Params contain `version: 2`, normalized
`repository`, `revision`, `scope`, `identity`, registered `scanId`, `prompt`,
`model`, `reasoningEffort`, and `runtime`:

- `pluginRoot` and `pluginVersion`: the matching bundled plugin.
- `stateDirectory` and `outputDirectory`: writable paths outside the repository.
- `environment` carries runtime paths and settings. The executor supplies
  inference credentials.

The CLI and executor must share these filesystem paths or explicitly transfer
the same state. This includes:

- The frozen checkout and matching `pluginRoot` tree, including its executable
  helpers, skills, and MCP server.
- The whole `stateDirectory`, including the registered workbench database,
  journals, and scan inputs; a live database file alone is not a consistent copy.
- `outputDirectory`, where the executor records its draft and the CLI later
  writes the validated manifest and findings. It also generates the report.
- The temporary files named by `CODEX_SECURITY_CONFIG_PATH` and, for path scans,
  `CODEX_SECURITY_TARGET_PATHS_FILE` in `runtime.environment`. These are required
  by preflight and scope binding, even though they can live outside the state
  and output directories.

Keep the supplied Node.js executable and plugin settings on the executor.
Select executables from the trusted host environment and keep them outside
the target checkout.

Keep these paths available throughout the invocation. The CLI removes its
temporary config/scope files when the invocation closes; caller-owned state
and output directories remain available. If remote work may outlive an
`acceptance_unknown` return, the host must preserve the files that work still
needs before returning that outcome. Use shared mounts or a coordinated transfer
that preserves the supplied path bindings, not independent copies of mutable
workbench state.

For path scans with the Linux CLI and a current plugin, use the inventory
path the scope helper reports. A Linux executor can keep the inventory in
`stateDirectory` outside the checkout and captured output. The state binding
may include one protected symlink and must exclude `..` from the path and
link target. Its protected directory must support executor-owned mode-`0600`
files and keep a reader open across writer close.

Other layouts use `scoped-source-input.jsonl` in scan output. If a later
shell loses the inventory, run the recovery command in the prompt. It may
replace an earlier output file, so the executor needs permission to remove it.
State transfers include private inventories named
`<scope-input-filename>.scoped-<24 lowercase hex digits>.jsonl`. Hosts can
remove the request's private inventories after execution finishes.

For repository and path scans, start a dedicated MCP server with the supplied
runtime environment. Expose it only to the intended executor. Send the
executor's thread ID in `_meta["openai/threadId"]`. Its first draft call
claims an unassigned scan. The session ID can differ from the thread ID.

Preserve `_meta["x-codex-turn-metadata"].parent_thread_id` on subagent calls.
A subagent can write only to a scan already assigned to it. Have the parent
save the final draft for its own scan.

For Standard repository and path scans, the draft tool returns `complete`
for the draft saved by that call after merging prior work. A `draft_written`
receipt can describe a progress save. The MCP server processes draft writes
for the same scan in arrival order. Use one writer per scan. Servers
sharing a workbench serialize Standard parent saves after authorization.
Across servers a final save can still reach validation first. Wait for a
checkpoint's receipt before resolving a task it introduces.

Before ending the turn, wait for all calls to finish and check both
`scan-manifest.json` and `findings.json`. A later save can reopen the
draft. If `scan.complete` is explicitly false, finish the
outstanding review and save an updated final draft in the same turn. A final
manifest can omit the flag. Leave blocked reviews incomplete. The CLI cannot
request another turn after the executor returns.

Before using the bundled diff review tools, the host must bind `scanId` to
the executor's thread. On Linux, run
`scripts/launch_codex_security_mcp --helper set-scan-thread` from `pluginRoot`
with the supplied environment. Pass the absolute state directory, registered
scan ID and executor thread ID as JSON on standard input.

```json
{
  "stateDirectory": "/path/to/state",
  "payload": { "scanId": "ID", "threadId": "THREAD" }
}
```

The equivalent command from the installed plugin directory is
`node scripts/workbench_db.mjs set-scan-thread --scan-id ID --thread-id THREAD`.
Confirm that the binding succeeded before using
the tools. Send the same thread ID in MCP request metadata
(`_meta["openai/threadId"]`).

Run the plugin stdio server from
`pluginRoot/scripts/launch_codex_security_mcp --stdio` with the supplied
environment. The executor needs the target files, plugin skills and registered
artifacts, and must expose `record_codex_security_scan_draft`. CLI workbench
finalization follows the turn. Merely returning model text is insufficient.
Separately provisioned executors must receive the exact frozen runtime/plugin
build and preserve state; do not interpret plugin schemas as strict Structured
Outputs schemas.

The execution response `result` has:

- Required `requestId` matching the execution request, and `status`:
  `completed`, `failed`, `canceled`, or `acceptance_unknown`.
- `sessionId`, required for completed execution and optional for other outcomes.
- Optional `finalResponse`, `message`, and structured `error` with numeric `code`,
  string `message` and optional `data`.
- Optional opaque host `usage`. Absence means unknown, never zero. The host collects
  it for diagnostics; these observations do not replace authoritative accounting.

A transport failure or mismatched receipt is not proof of non-acceptance. The
CLI stops without resubmitting and leaves reconciliation to the host. The terminal
result retains `execution` even when scanning fails or is canceled. The runtime's
`hostProtocolVersion` is 3 for bundles supporting both protocols.
A package-exported example is available at
`@openai/codex-security/schemas/hosted-scan-v2.fixture.json`. Its `response` is
the executor's reply; `terminal` is the separate final scan receipt. The example
hashes and sizes are illustrative and do not validate any real files.

| Final scan status      | Host handling                                                                                    |
| ---------------------- | ------------------------------------------------------------------------------------------------ |
| `completed`            | Verify artifact receipts and seals before accepting output.                                      |
| `failed` or `canceled` | Retain identity, diagnostics and any execution/usage receipt.                                    |
| `acceptance_unknown`   | Reconcile the existing remote attempt and collect usage before cleanup; do not resubmit blindly. |

Reconciliation uses the host's durable attempt/session identifiers and provider
status. Preserve state and output for inspection, and cancel or join remote work
before releasing resources it still uses. The hosted API has no replay store,
resume, or finalize-only operation: calling `runHostedScan` again registers a new
scan. A provider reporting execution completion does not substitute for a
validated, sealed scan receipt.

## Optional owner suggestions

Set `ownerSuggestions: true` to record ownership evidence during the existing
scan execution. The scan agent may include an optional hint on each finding:

```json
{
  "extensions": {
    "ownerSuggestion": {
      "email": "alex@example.test",
      "commit": "0123456789012345678901234567890123456789",
      "reason": "Maintains the affected source."
    }
  }
}
```

Use an observed contributor email and a full supporting commit hash from Git
blame/history for the affected source. Omit the hint when ownership is unclear.
The scan collects hints within its session and budget. Findings take priority
over optional hints.

After sealing the scan, the SDK builds `owner-suggestions.json` without inference.
CODEOWNERS declarations take precedence. Other hints must match an observed Git
identity and supporting commit in the finding's evidence. Missing hints abstain;
invalid hints produce per-finding owner errors. Neither invalid hints nor report
failures invalidate sealed findings. A completed receipt includes the artifact
when available, or `ownerSuggestionsError` if finalization fails.

Read the owner report at the path in the receipt. Validate its JSON and
revision before use. Finalization uses `suggestOwnersFromScan` and can run
after the scan reaches `maxCostUsd`.

The standalone `suggestOwners` API and `suggest-owners` command can call a
model under their own budget. Both paths use the same CODEOWNERS rules, Git
evidence, identity checks, and report format.

## Progress, cancellation and artifacts

The host sends `execution.progress` notifications with `{requestId, event}`.
The CLI forwards valid progress/activity through `scan.progress` notifications
with `{id: <original run RPC id>, event}`. Invalid optional event payloads are
ignored; mismatched request IDs are rejected. Stdout contains JSON-RPC only.

Send `{"jsonrpc":"2.0","method":"cancel","params":{"id":"run"}}` with the
original run request ID. During checkout verification, cancellation returns a
canceled receipt with the requested checkout, scope, and rubric without starting
the executor. Invalid request fields still return a JSON-RPC error.

After dispatch, the CLI aborts its executor signal, emits `execution.cancel`
with `{requestId}`, and waits for the host's outcome, including any usage,
before returning a canceled result. If a scan was registered, its durable
lifecycle and final receipt record cancellation even if the executor reports
failure. The `execution` field retains that failure, its diagnostics, and any usage.

A caller deadline during checkout verification returns a failed result without
registering a scan. After registration it records a failed scan, including
when the executor acknowledges the deadline with a canceled execution.
If the executor reports `acceptance_unknown`, the local scan records `failed`
and the host receives `acceptance_unknown` for reconciliation.

The host must continue reading notifications while executing. SIGINT/SIGTERM, output errors/closure, and cancellation with
blocked output terminate the transport even while a write callback is stuck.
Input EOF before the terminal response fails the run; EOF while that response is
flushing waits for the write callback. A selected successful result is not a
successful delivery. Hosts own deadlines and independently cancel remote work
and reconcile known execution identities after transport failure.

Preparation failures include typed `error.data.reason` for missing, escaping,
aliased or syntactically invalid paths and revision mismatch. Other failures
must not be presented as missing paths.

The terminal run result includes `version: 2`, `status`, frozen
identity/revision/normalized scope, output directory, scan ID when registered,
plugin version when known, `provenance` (CLI/plugin/build identity), optional `execution`,
and `artifacts`. Coverage limitations remain diagnostics in completed scans.
Required-output failures return `failed`.

### Artifact verification

Accept files only from a `completed` result. Keep the output directory private
to the attempt. Prevent other writes from the start of finalization through
verification. Each `{path, sha256, bytes}` entry describes the bytes the CLI
read during finalization.

- The CLI checks the manifest and sealed files against their validation digests.
  A mismatch fails finalization.
- A checkpoint receipt hashes the file bytes. Its `scan.preservedSources`
  digest can differ when it covers a canonical serialization of the JSON.
- A hash alone cannot verify the original content of a generated report.
  Ingest sealed findings and verify `report.md` and `owner-suggestions.json`
  separately if you use them.

Verify the scope, revision and seals. Resolve each path inside the output
directory and compare the size and SHA-256 of your copy with the receipt.

## Deep scans (v3)

Send the same `run` envelope and frozen repository, scope, model, identity,
runtime paths and optional rubric as v2, with `version: 3` and `mode: "deep"`.
Omit `scope` for the whole repository or supply the same canonical path list.
Diff targets are unsupported in v3. The optional `deepScan` object uses the ordinary CLI defaults:

```json
{
  "version": 3,
  "mode": "deep",
  "repository": "/workspace/repository",
  "revision": "0123456789012345678901234567890123456789",
  "outputDirectory": "/scan/output",
  "stateDirectory": "/scan/state",
  "model": "gpt-5.6-sol",
  "reasoningEffort": "high",
  "identity": {
    "runId": "example-run",
    "attemptId": "example-attempt",
    "buildId": "runtime-build"
  },
  "deepScan": {
    "workers": 4,
    "subagents": 3,
    "stopAfterNoNew": 4,
    "stopAfterConsecutiveErrors": 3,
    "maxDiscoveryRuns": 40,
    "maxTimeHours": 96
  }
}
```

The CLI runs the Deep coordinator locally without local model inference. The
coordinator owns discovery scheduling, comparison, stopping and finalization;
the host owns each remote execution session. A v3 executor must implement both
`run(request, options)` and `release(sessionId)`. These calls can overlap: keep
reading the protocol while work runs, correlate every response by request ID,
and preserve shared state and path bindings across all sessions.
Use `HostedScanExecutor` for an SDK executor that handles both protocol versions;
the existing `ScanExecutor` and `ScanExecutionRequest` types retain their v2 defaults.

### Execution requests and session lifetime

Each `execution.run` has its own `requestId` and retains the v2 frozen context,
prompt, model and runtime fields. V3 adds:

| Field             | Host behavior                                                                                          |
| ----------------- | ------------------------------------------------------------------------------------------------------ |
| `workerId`        | Use the coordinator’s worker ID across turns.                                                          |
| `kind`            | Distinguish `discovery` from `comparison`.                                                             |
| `subagents`       | Apply the requested subagent allowance, including zero.                                                |
| `resumeSessionId` | Continue the indicated existing session instead of starting a new one.                                 |
| `artifactContext` | Make the supplied worker artifact root and optional discovery board available at their supplied paths. |
| `outputSchema`    | Apply the supplied output schema when present.                                                         |

As soon as a session starts, send an `execution.progress` notification before
waiting for the turn to finish:

```json
{
  "jsonrpc": "2.0",
  "method": "execution.progress",
  "params": {
    "requestId": "request-1",
    "event": { "type": "session.started", "sessionId": "session-1" }
  }
}
```

In the SDK, call `options.onEvent` with the same `session.started` event. The
coordinator needs that identity while the turn is active; returning it only in
the final receipt is too late for session control. Continue sending ordinary
progress/activity events with the originating request ID. Responses retain the
same execution receipt shape as v2, with optional `turnId` for a particular turn.
Each continuation returns a separate receipt and its recorded usage.

`HostedScanExecutor` accepts these session notifications through
`HostedScanExecutionEvent`. The scan's public `onEvent` callback and the Standard
`ScanExecutionEvent` type continue to expose only progress and activity.

Use a distinct session for each new worker and comparison. A continuation
must use the requested session. The terminal receipt must agree with the
session announced at startup. If its identity is uncertain, the host must
reconcile that execution before releasing its resources.

Keep a completed session available for continuation until the CLI requests
release. A release can overlap another worker's execution or cleanup:

```json
{"jsonrpc":"2.0","id":"release-1","method":"execution.release","params":{"version":3,"sessionId":"session-1"}}
{"jsonrpc":"2.0","id":"release-1","result":{"status":"completed","sessionId":"session-1"}}
```

Release acknowledges cleanup of that session, without another model turn.
Session continuation belongs to the current invocation; it does not add a
resume or replay operation for a completed or disconnected hosted scan.

### Cancellation, receipts and acceptance

The coordinator may send `execution.cancel` for one active request when its
discovery budget or stopping condition is reached. Cancel that request and
return its recorded outcome and usage; keep serving other requests, including
comparison and release. In the SDK, this is the individual `run` call's
AbortSignal. Run-level `cancel` aborts every active execution. The transport
retains their receipts and allows session release after cancellation, while
rejecting new execution work.

V3 terminal results include `version: 3`, `mode: "deep"`, the resolved
`deepScan` settings, `coordinatorStatus` when known, and `executions` in dispatch
order. A response that arrives earlier does not move its receipt ahead of an
earlier dispatch. Each `execution.run`, including a continuation or comparison,
has a separate entry; release acknowledgments are not execution receipts. V2
continues to return its single `execution` field.

Usage is an opaque host observation and may lack model attribution. Preserve
that uncertainty: absence is not zero, and the requested model is not evidence
that unattributed usage belongs to that model. Host accounting remains
authoritative.

An `acceptance_unknown` outcome, lost connection, or mismatched receipt does not
authorize replay. Retain the dispatch identities and known session identities,
reconcile remote work, and collect usage before cleanup. The CLI does not
resubmit the uncertain request or fall back to local inference. Deep results
use the same sealed artifact validation and acceptance rules as Standard scans;
coordinator success alone does not establish a completed scan.

The package exports
`@openai/codex-security/schemas/hosted-scan-v3.fixture.json` with synthetic
parallel discovery requests, a continuation, comparison, early session
progress, release, cancellation, and a final receipt. Its responses deliberately
arrive out of order while terminal receipts remain in dispatch order. The
cancellation message is an independent example, and artifact hashes and sizes
are illustrative rather than receipts for real files.
