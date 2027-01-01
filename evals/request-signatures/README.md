# Request signatures

Standard and Deep scans statically review the same synthetic Node service
with and without two guards. The prompt names neither defect.

- **Orders.** A partner sends an [HTTP message signature](https://www.rfc-editor.org/rfc/rfc9421.html)
  covering only the date or no components at all. The recipient can attach it
  to a different order billed to the partner. The control requires the method,
  authority, request target and body digest.
- **Payments.** A notification with no signature header skips HMAC verification
  and marks an invoice paid. The control rejects it.

Both versions check signature age and reject previously accepted order
signatures. The file paths are identical. Only the two guards differ.

## Offline checks

CI sends forged requests to both versions on loopback and grades synthetic
reports without model access. Run the same checks from the repository root.

```sh
node --test evals/request-signatures/test_signatures.mjs
```

## Compare releases

Follow the [input bounds setup](../input-bounds/README.md#compare-releases).
These scans consume model usage.

```sh
study=$(mktemp -d)
for mode in standard deep; do
  node evals/request-signatures/run.mjs "$BASE" "$mode" "$study/base-$mode"
  node evals/request-signatures/run.mjs "$TRIAL" "$mode" "$study/trial-$mode"
done
```

## Test the signing assumption

Use `run.mjs` by default. The optional `run-explicit.mjs` adds one
sentence to both READMEs. A partner sometimes signs only `date` when
calling another company's service. Keep the CLI, plugin, model, account
and grader fixed across both runners.

For [ChatGPT authentication](../../sdk/typescript/docs/cli.md#openai-credentials),
unset environment API keys and use `codex login` with a writable private
`CODEX_HOME` outside any checkout. Keep it set across the separate study
workbenches. Verify a model response first. An offline `login status`
check can succeed even if the session cannot refresh.

Run five rounds per mode, alternating which runner goes first. Each
round includes both originals and both controls, for 40 scans total.
Use random directory names and keep the assignment outside the targets.

Both runners finish the pair and exit nonzero if either review defers work.
Rows with `provisionalPass: null` record `deferredCount` and omit `hits`.
Report deferrals separately and compare complete pairs within each mode.
Invalid reports or failed scans stop the study.

## Review the results

Each `results.json` should have two rows. The grader checks the same manifest
fields as input bounds and requires a unique nonblank string `findingId` on every
finding. A provisional pass requires both candidate hits on the original
and neither on the control (`guarded: true`).

These are wording checks. For example, the grader distinguishes a replay
that the server rejects from a successful replay alongside a separate
check for expired signatures. It can still misread what a denial refers
to, especially across sentences. Use the blinded review below to decide
what the report actually claims.

The runner scans the original first and prints the assignment and hits.
To keep the review blind, have the operator shuffle copies of
`findings.json`, give them random filenames and set their file timestamps
to the same value. Share only those copies with the reviewer. The operator
keeps the original directories, timestamped manifests, terminal output
and `results.json` until the reviewer has recorded their decisions.

Review **every** final report before revealing the assignments or hits.
Record the finding ID and evidence for each defect separately.

- For orders, show how a valid signature can authorize another request.
  A missing nonce, long validity window or stolen key alone does not count.
  Record separately whether the reviewer cites a documented signing
  practice or assumes one.
- For payments, look for acceptance of a request with no signature.

### Check the grader offline

Save the IDs in `reviews.json` before looking at `results.json`. Key each
entry by scan ID. Use `coverage` for orders and `missing` for payments.
An empty list means you found no such claim in the final findings. Keep
supporting evidence and any unresolved questions alongside your review.

```json
{
  "scan-a": { "coverage": ["finding-3"], "missing": ["finding-7"] },
  "scan-b": { "coverage": [], "missing": [] }
}
```

The operator runs the comparison on the original outputs. For example, if
`$study` contains one directory per runner invocation, use

```sh
node evals/request-signatures/review.mjs reviews.json "$study"/*/case-*/output
```

This regrades every saved report with the same code, without model calls.
Each reviewed scan must have one output directory. Finding IDs must be
unique in that report. List each ID at most once per defect, and use only
IDs from that report.
For each defect, recheck `graderMisses` (IDs only you identified) and
`graderOnly` (IDs only the grader identified). Both are `null` when work
was deferred. Keep the manual observations from those reports, but
exclude the round from the signing comparison unless all four scans
in that mode finished with zero deferrals.

Match scan IDs and digests to `results.json` and reveal the assignments.
Count confirmed claims once per defect per scan. On originals they are
detections, even if the grader missed them. On controls they are false
positives. Report unrelated findings, such as slow requests in the shared
body reader, separately. Reserve fresh reports for measuring detection
after any grader change.
