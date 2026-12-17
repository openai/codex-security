# Hosted patching and fix verification

`runHostedRemediation(input, { executor, signal, onEvent })` generates one
patch or verifies one fix with your host's executor. It uses the same skills,
prompts, and result schemas as the local CLI, without starting local inference.
It is separate from the Standard scan API and creates no scan or workbench state.

The host prepares an isolated checkout at a frozen HEAD, supplies the original
finding evidence and repository instructions, and enforces the requested sandbox.

- For patching, the agent must edit the checkout and leave changes uncommitted so
  the host can capture the diff.
- For verification, the host must first apply the exact candidate patch to its
  recorded base. The API does not apply the patch or infer a branch from the
  finding. The host checks the candidate's bytes and digest, and confirms that
  verification did not change them.

The API checks HEAD before dispatch and before accepting completed execution.

In this TypeScript host integration, `executor` is your application's
`RemediationExecutor`. It runs the request in the prepared checkout and returns
an execution receipt. Substitute the frozen revision, finding evidence, model
and attempt identity from your host.

```ts
import { runHostedRemediation } from "@openai/codex-security";

const result = await runHostedRemediation(
  {
    version: 1,
    operation: "verify", // or "patch"
    repository: "/workspace/repository",
    revision: "0123456789012345678901234567890123456789",
    finding: {
      id: "finding-1",
      context:
        "Original vulnerability, source evidence, reproducer, and controls.",
    },
    instructions: "Preserve existing repository conventions.",
    validationInstructions:
      "Run the focused reproduction and legitimate control.",
    model: "your-model",
    reasoningEffort: "high",
    identity: {
      runId: "run-1",
      attemptId: "attempt-1",
      buildId: "runtime-build",
    },
  },
  { executor },
);
```

Read `result.verification?.status` and its evidence before marking a finding
fixed. A completed request can return `still_vulnerable` or `inconclusive`.

Both instruction fields are optional and are distinct from finding data.
Reasoning effort is passed through unchanged so the selected model and provider
determine which values they support.
Verification remains read-only even when validation instructions request setup:
a required check that cannot run without repository changes is a proof gap,
not permission to edit. Generation's ordinary skill checks and standalone
verification are separate operations.

Set `verificationMode: "static"` to review attack paths, bypasses, and legitimate
behavior from source and diffs, without installing dependencies or executing
builds, tests, reproducers, or the application. Select it for both `patch` and
`verify` requests when both stages should be static. Use `"standard"` (the
default) when runtime checks are appropriate.

In static mode, treat validation instructions as questions to answer from source.
Missing runtime tooling alone is not a blocker, but a material proof gap still
requires `blocked` or `inconclusive`. Cite source evidence in the result and say
that runtime checks were not performed. Retain and display the selected mode
with each attempt. Static mode sets an assessment policy; it does not change
sandbox permissions or enforce the scope itself.

The executor receives one request with a unique `requestId`, operation,
repository/revision, identity, finding ID, prompt, model, reasoning effort,
`sandbox` (`workspace-write` for patch, `read-only` for verify), and
`runtime: { pluginRoot, pluginVersion }`. Its receipt contains the same
`requestId`, `status` (`completed`, `failed`, `canceled`, or
`acceptance_unknown`), `sessionId` (required for completed execution), and
optional `finalResponse`, opaque `usage`, `message`, and `error`.

The returned result retains the execution receipt, runtime provenance and request
identity even when the patch or verification report fails validation. If the host
reply itself fails receipt validation, the result has `status: "failed"` and
`error.code: "INVALID_RESULT"`. It preserves the reply in `rawExecution` and
omits `execution`. Use the raw reply only for reconciliation.

A `completed` result means execution and result validation finished. Check the
operation-specific outcome before treating the finding as fixed.

- `patch` contains `occurrenceId`, `status` (`verified`, `no_change`, `blocked`,
  or `failed`), `files`, and optional `verification`/`reason`. Verified and
  no-change outcomes require verification evidence; blocked and failed outcomes
  require a reason. The host must inspect the actual changes, collect the
  canonical diff, and run separate verification.
- `verification` contains `id`, `status` (`fixed`, `still_vulnerable`, or
  `inconclusive`), and nonempty `evidence`, the same fields used by local
  `verify-fix`. The finding ID must match the request. A `fixed` verdict needs
  evidence that the original exploit path is closed and legitimate behavior
  still works. If the selected mode cannot establish that, use `inconclusive`
  unless the evidence shows the finding is still vulnerable.

Hosted and local verification use the same verdict parser and do not require
`checks`. At the hosted boundary, a `fixed` verdict is rejected if a nonempty
`checks` array matches the SDK 0.6.0 check format and reports a `failed` or
`not_run` required check. Other extra fields are ignored.

When upgrading from SDK 0.6.0, remove imports of `FindingVerificationCheck`
and read `verification.status` and `verification.evidence`. The SDK no longer
returns `verification.checks`. The executor's original report, when supplied,
remains in `execution.finalResponse`. Invalid or contradictory verdicts return
`INVALID_RESULT` with the execution receipt.

The host saves attempts and artifacts, handles cancellation and reconciliation,
tracks usage, and controls publication. Neither operation publishes a pull
request or closes a finding. If saving a result fails, retry that write without
resubmitting execution.

## Resumable repairs

Use `cs patch run` to dispatch multi-pass repairs from an agent or job queue.
The CLI coordinates the roles across separate invocations. It starts no
models and leaves the original checkout untouched. The host supplies the
agents, enforces their sandboxes and owns the private state directory.

Start with a clean checkout at a full Git commit. Save the
[example input](hosted-patch/SKILL.md#prepare-once) as `input.json` and
substitute the checkout root, commit, finding, model and identity. Use
`operation: "patch"` and `mode: "multi-pass"`. Set `STATE` to a new or empty
private directory outside the repository. Keep it private throughout the run
because it contains source, role responses and reviews.

```sh
cs patch run skill
cs patch run init --input input.json --state "$STATE"
cs patch run next --state "$STATE"
cs patch run submit --state "$STATE" --result result.json
# Repeat next and submit until the status is ready.
cs patch run finalize --state "$STATE" > decision.json
```

The default is one proposal and up to three rounds. The optional positive
integers `candidates` and `maxRounds` follow the
[multi-pass routing rules](../../../docs/multi-pass.md). Pass repository
guidance in `instructions` and requested checks in `validationInstructions`.
The file protocol supports patch proposals only. It has no authenticated
command stream for confirming an existing fix.

### Dispatch and resume

`next` returns `model`, `reasoningEffort` and the outstanding `requests`.
Start a fresh session for each request in its `directory` using the supplied
`prompt`, `outputSchema`, `workspace` and `sandbox`. The agent needs the same
paths and read access to the borrowed Git objects. Only a solver may write in
its assigned workspace. Reviewers share a read-only candidate checkout.

Stop each role and release its mount before submitting its answer. Workspaces
can move after submission. Save the exact JSON response as a string in
`finalResponse`. An optional `sessionId` identifies the caller's session.
For example, a review submission in `result.json` could contain

```json
{
  "requestId": "00000000-0000-4000-8000-000000000001",
  "finalResponse": "{\"assessment_md\":\"The query still filters orders by tenant.\"}"
}
```

Submit one result at a time in any order. If interrupted, repeat `next` with
the same CLI, checkout and state. Reconcile the returned IDs with running
agents before dispatching them again. Stale IDs are rejected. Keep pending
workspaces intact. The CLI can rebuild completed checkouts from captured diffs.

### Collect the decision

When the status is `ready`, `finalize` returns the same decision on every
call. Inspect `status`, `evidence`, `executions` and `trees`. For `accepted`,
read the patch and PR description from `candidate.output` and the corresponding
Git tree from `trees[candidate.patch_id]`. For `failed`, check `reason` and the
individual ratings. The CLI measures tree checks separately from role reports.
Those checks cannot establish which agent ran a command or verify that the host
enforced isolation. Verify the exported patch before closing a finding.

## JSON-RPC launcher

Use the public CLI to run the hosted protocol:

```bash
codex-security patch --host
codex-security verify-fix --host
```

Use `--host` alone with either command. The `run` request supplies all settings,
and its `operation` must match the command: `patch` or `verify`, respectively.
The host executes the model request for either command.

The SDK also exports `runHostedRemediationProtocol` for in-process hosts.

Use one JSON object per line. Send one `run` request whose `params` are the
input above. Respond to `execution.run` with the executor receipt. `execution.progress` notifications use `{ requestId, event }` and are
forwarded as `remediation.progress` with `{ id: originalRunId, event }`. Send
`cancel` with `{ id: originalRunId }` to receive `execution.cancel`; then return
the final execution receipt so usage and session identity survive cancellation.
The transport emits one terminal result. Preparation failures are JSON-RPC
errors; a mismatched HEAD includes `error.data.reason: "revision_mismatch"`.

If a completed execution ends at a different commit, the terminal `result` has
`status: "failed"`, `error.code: "INVALID_RESULT"`, and
`error.reason: "revision_changed"`. It retains the execution receipt and omits
the patch or verification outcome. To retry, start a new attempt in a fresh
checkout at `result.revision`. If Git cannot resolve HEAD after execution, the
result also fails with `INVALID_RESULT` and omits `error.reason`.

To run the deterministic installed-package smoke check, use a source checkout
of this repository and run the following from `sdk/typescript`. The script is
not included in the npm package and needs no model credentials:

```sh
node scripts/smoke-hosted-remediation.mjs /path/to/node_modules/@openai/codex-security
```

It uses a fake executor over real pipes, prepares a synthetic candidate, and
checks both operation contracts. It does not evaluate actual model fixes.
