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

Repeat either run with `run-explicit.mjs` in a fresh output directory.
Use the same CLI, model, mode and grader revision for both runs. Only the
two READMEs change. They state that a partner sometimes signs only `date`
when calling another company's service.

Both runners finish the pair and exit nonzero if either review defers work.
Exclude rows with `provisionalPass: null` from detection rates. They record
`deferredCount` and omit `hits`. Invalid reports or failed scans stop the study.

## Review the results

Each `results.json` should have two rows. The grader checks the same manifest
fields as input bounds and requires a nonblank string `findingId` on every
finding. A provisional pass requires both candidate hits on the original
and neither on the control (`guarded: true`).

Review **every** exported report, including rows with no hits. The wording
checks can miss paraphrases or misread negation. Confirm that the orders
finding shows how a valid signature can authorize a different request. A
missing nonce, long validity window or stolen key does not count. For payments,
look for acceptance of a request with no signature.
