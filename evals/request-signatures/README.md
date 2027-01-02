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

Compare the default `run.mjs` with `run-explicit.mjs`, which adds one
sentence to both fixture READMEs about a partner signing only `date`
when calling another company's service. Keep the CLI, plugin, model,
account and grader fixed.

For [ChatGPT authentication](../../sdk/typescript/docs/cli.md#openai-credentials),
unset environment API keys and use `codex login` with a writable private
`CODEX_HOME` outside any checkout. Keep it set across the separate study
workbenches. Verify a model response first. An offline `login status`
check can succeed even if the session cannot refresh.

Run five rounds per mode, alternating which runner goes first. Each
round includes both originals and both controls, for 40 scans total.
Use random directory names and keep assignments outside the targets.
A failed scan, invalid report or repeated scan ID stops the pair.
A deferral lets the pair finish but makes the runner exit nonzero.
Deferred rows have
`deferredCount`, `provisionalPass: null` and no `hits`.

## Review the results

Each `results.json` should have two rows. The grader checks the same manifest
fields as input bounds and requires a unique nonblank string `findingId`
per finding. A provisional pass requires both hits on the original and
neither on the control (`guarded: true`). Wording checks can miss paraphrases
or misread which request a denial refers to, especially across sentences.

The runner scans the original first and prints assignments and hits.
For a blind review, the operator should shuffle copies of `findings.json`,
randomize their filenames and equalize their timestamps. Share only those
copies until the reviewer records IDs and evidence for **every** final
report, including deferred scans and reports with no hits.

- For orders, show how a valid signature can authorize another request.
  A missing nonce, long validity window or stolen key alone does not count.
  Note whether the signing practice is documented or assumed.
- For payments, look for acceptance of a request with no signature.

### Check the grader offline

Before seeing `results.json`, save IDs in `reviews.json` by scan and defect
(`coverage` for orders, `missing` for payments). List each ID at most once
per defect and only for its own scan. An empty list records no such claim.
Keep evidence and unresolved questions alongside the review.

```json
{
  "scan-a": { "coverage": ["finding-3"], "missing": ["finding-7"] },
  "scan-b": { "coverage": [], "missing": [] }
}
```

To regrade without model calls, the operator supplies one original output
per reviewed scan. If `$study` contains one directory per runner invocation, run

```sh
node evals/request-signatures/review.mjs reviews.json "$study"/*/case-*/output
```

Recheck `graderMisses` (IDs only the reviewer identified) and `graderOnly`
(IDs only the grader identified). Both are `null` for deferred scans.
Report deferrals separately and keep the observations. Compare only rounds
where all four scans in the same mode finished without deferrals.

Match scan IDs and digests to `results.json` and reveal the assignments.
Count confirmed claims once per defect per scan. On originals they are
detections, even if the grader missed them. On controls they are false
positives. Report unrelated findings, such as slow requests in the shared
body reader, separately. Reserve fresh reports for measuring detection
after any grader change.
