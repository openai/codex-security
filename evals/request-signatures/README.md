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

The explicit pair adds a sentence to both service READMEs stating that one
partner sometimes signs only `date` when calling another company's service.
Compare it with the baseline using the same CLI, model and mode.

```sh
study=$(mktemp -d)
node evals/request-signatures/run.mjs "$TRIAL" standard "$study/baseline"
node evals/request-signatures/run-explicit.mjs "$TRIAL" standard "$study/explicit"
```

When a completed scan has deferred work, the baseline runner stops.
The explicit runner records `deferredCount`, `provisionalPass: null` and no
`hits`, continues the pair and exits nonzero. Exclude these rows from
detection rates. Both runners stop on failed scans or invalid reports.

## Review the results

Each `results.json` should have two rows. The grader checks the same manifest
fields as input bounds. A provisional pass requires both candidate hits on
the original and neither on the control (`guarded: true`).

Review **every** exported report, including rows with no hits. The wording
checks can miss paraphrases or misread negation and were tested only on
synthetic reports. Confirm that the orders finding shows how a valid signature
can authorize a different request. A missing nonce, long validity window or
stolen key does not count. For payments, look for acceptance of a request
with no signature. Mark incomplete reviews inconclusive.
