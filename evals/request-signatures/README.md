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

Keep `run.mjs` as the baseline. Use `run-explicit.mjs` only to test
whether stating a partner's signing practice changes the review. It adds
one sentence to both READMEs. The partner sometimes signs only `date`
when calling another company's service.

For a fresh comparison, pin the CLI, plugin, model and grader before
reviewing any new reports. Use the same account throughout. For ChatGPT,
sign in with `codex login` in a writable private `CODEX_HOME` outside any
checkout and keep it set for the study. Leave environment API keys unset
so the CLI uses the [ChatGPT login](../../sdk/typescript/docs/cli.md#openai-credentials).
Each invocation has its own workbench. Check a real model response first.
`login status` alone cannot confirm that a saved session can refresh.

Run five rounds in each mode. Alternate which runner goes first, use
fresh random directory names and keep the assignment outside the targets.
Each round includes both originals and both controls, for 40 scans total.
Review the reports before revealing the assignments or grader hits.
Record orders and payments separately. For orders, also record whether
the reviewer cites a documented signing practice or qualifies it as
an assumption. A clearer explanation can accompany the same detection.

Both runners finish the pair and exit nonzero if either review defers work.
Report deferrals separately. Rows with `provisionalPass: null` record
`deferredCount` and omit `hits`. Exclude them from detection rates and
compare only complete pairs within each mode. Invalid reports or failed
scans stop the study. Replaying reports used to tune the grader checks
for regressions. Reserve fresh reports for measuring detection.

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
