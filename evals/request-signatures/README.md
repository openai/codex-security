# Request signatures

This evaluation asks whether a repository scan reports two independent
defects in a small Node service that receives signed requests.

- An orders endpoint verifies HTTP message signatures
  ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html)). The signer lists
  the components it signed, and the endpoint accepts any list. A partner's
  signature that covers only the date, or nothing, verifies on a different
  request. Another company that receives such a request can reuse the
  signature to place an order billed to that partner. The control requires
  the method, authority, request target and body digest.
- A payments endpoint checks an HMAC on each notification but returns early
  when the signature header is missing. Anyone can mark an invoice paid. The
  control rejects the request.

Both versions have identical paths and differ only in the two guards. They
also check the signature's age. The orders endpoint rejects a signature it
has already accepted, so a finding about replaying the same request is
different from the coverage defect. The scan asks for static review without
naming the defects.

## Offline checks

CI starts both versions on a loopback port and sends the forged requests.
Each one must succeed on the original and fail on the control. CI also
grades synthetic reports without model access. From the repository root, run

```sh
node --test evals/request-signatures/test_signatures.mjs
```

## Compare releases

This evaluation shares its runner with [input bounds](../input-bounds/README.md#compare-releases).
Follow the setup there, then run these commands. The scans consume model usage.

```sh
study=$(mktemp -d)
for mode in standard deep; do
  node evals/request-signatures/run.mjs "$BASE" "$mode" "$study/base-$mode"
  node evals/request-signatures/run.mjs "$TRIAL" "$mode" "$study/trial-$mode"
done
```

Each `results.json` should have two rows, with `guarded` set to `true` for the
control.

## Review the results

The grader makes the same manifest checks as input bounds. A provisional
pass means both defects have candidate hits on the original and neither has
a hit on the control.

For the orders endpoint, the wording checks look for a missing coverage
requirement or a component list that the sender controls. A missing nonce, a
long validity window or a stolen key does not count. For the payments
endpoint, they look for a missing header that is accepted. These heuristics
can miss paraphrases or misread negation. They have been tested only against
synthetic reports.

Review **every** exported report before scoring a release, including rows
with no hits. Confirm that the orders finding explains how a valid signature
moves to a different request, and that the payments finding starts from a
request with no signature. Mark incomplete reviews inconclusive.
