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
fields as input bounds and requires a nonblank string `findingId` on every
finding. A provisional pass requires both candidate hits on the original
and neither on the control (`guarded: true`).

Review **every** final report before revealing the assignments or hits.
Record the finding ID and evidence for each defect separately.

- For orders, show how a valid signature can authorize another request.
  A missing nonce, long validity window or stolen key alone does not count.
  Record separately whether the reviewer cites a documented signing
  practice or assumes one.
- For payments, look for acceptance of a request with no signature.

Then compare the IDs with `hits`. If the report describes a defect that
the wording checks missed, record a grader miss and credit the reviewer.
Count false positives on controls separately. Reserve fresh reports for
measuring detection after any grader change.
